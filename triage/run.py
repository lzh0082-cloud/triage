"""Run LLM triage of SAST alerts under the context conditions.

    python -m triage.run --tp 60 --fp 40 --seed 1 --models ds-flash --out results/pilot

Records go to <out>/records.jsonl (one line per alert x condition x model); responses are cached in
results/llm_cache.sqlite, so reruns are free and resume after an interruption. The run stops on a fatal API
error (balance, quota, authentication) and when the estimated spend reaches --budget (CNY).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import cases as cs
from . import javacode as jc
from .llm import OpenAICompatibleClient, ResponseCache

DASHSCOPE = ("https://dashscope.aliyuncs.com/compatible-mode/v1", "SGV_QWEN_KEY", "~/.sgv_qwen_key")
DEEPSEEK = ("https://api.deepseek.com/v1", "SGV_API_KEY", "~/.sgv_deepseek_key")
GEMINI = ("https://generativelanguage.googleapis.com/v1beta/openai", "SGV_GEMINI_KEY", "~/.sgv_gemini_key")
OPENROUTER = ("https://openrouter.ai/api/v1", "SGV_OPENROUTER_KEY", "~/.sgv_openrouter_key")
# name -> (API model, max_tokens, extra request fields, endpoint, price CNY per 1M tokens (input, output))
# Prices are estimates for the budget guard only; check the provider's page before a large run.
# Raised on 2026-12-04 (DeepSeek x2, Bailian x1.6) after the consoles showed actual spend above these estimates.
MODELS = {
    "flash": ("deepseek-chat", 3000, {}, DEEPSEEK, (4.0, 6.0)),                                  # DeepSeek API
    "ds-flash": ("deepseek-v4.1-flash", 3000, {"enable_thinking": False}, DASHSCOPE, (1.0, 2.0)),  # via Bailian
    "qwen3.7-flash": ("qwen3.7-flash-2026-07-15", 3000, {"enable_thinking": False}, DASHSCOPE, (1.6, 6.4)),
    "glm-5.2": ("glm-5.2", 3000, {"enable_thinking": False}, DASHSCOPE, (6.4, 25.6)),
    "kimi-k3": ("kimi-k3", 3000, {"enable_thinking": False}, DASHSCOPE, (6.4, 25.6)),
    # Model extension after the registered study (exploratory): reasoning modes of the same vendors.
    "ds-reasoner": ("deepseek-reasoner", 16000, {}, DEEPSEEK, (4.0, 6.0)),                        # DeepSeek API
    "qwen3.7-flash-think": ("qwen3.7-flash-2026-07-15", 16000, {"enable_thinking": True}, DASHSCOPE, (1.6, 16.0)),
    # Non-Chinese vendor, Gemini API free tier (no charge; rate-limited), thinking off.
    "gemini-3.5-flash": ("gemini-3.5-flash", 3000, {"reasoning_effort": "none"}, GEMINI, (0.0, 0.0)),
    # Via OpenRouter (prices in CNY at 7.1 per USD). GPT-5.x ignores temperature, so its answers are not pinned.
    "gpt-5.4-mini": ("openai/gpt-5.4-mini", 3000, {"reasoning": {"effort": "none"}}, OPENROUTER, (5.3, 32.0)),
    "or-gemini-3.5-flash": ("google/gemini-3.5-flash", 3000, {"reasoning": {"effort": "minimal"}}, OPENROUTER,
                            (10.7, 64.0)),
    # GEMINI_DIRECT=1 serves the same model (same thinking level) from Google AI Studio instead of OpenRouter, under
    # the same name so it pairs with the OpenRouter cells. Used for the whole agent condition (2026-12-05).
    **({"or-gemini-3.5-flash": ("gemini-3.5-flash", 3000, {"reasoning_effort": "minimal"}, GEMINI, (10.7, 64.0))}
       if os.environ.get("GEMINI_DIRECT") == "1" else {}),
    # Flagship check (2026-12-07), Google AI Studio. Thinking cannot be turned off; at "low" the model refused most
    # trial prompts, so "high" is used.
    "gemini-3.1-pro": ("gemini-3.1-pro-preview", 16000, {"reasoning_effort": "high"}, GEMINI, (14.2, 85.2)),
    # Via OpenRouter, thinking off. Haiku 5.5 accepts no temperature either, so its answers are not pinned.
    "haiku-5.5": ("anthropic/claude-haiku-5.5", 3000, {"reasoning": {"enabled": False}}, OPENROUTER, (0.71, 3.55)),
}

SYSTEM = ("You are an application security engineer who triages alerts from a static application security "
          "testing (SAST) tool. For each alert, decide whether it is a true positive (untrusted input reaches the "
          "sink in an exploitable way) or a false positive. Only the file shown is available; code in other files "
          "cannot be inspected.")
TASK = ("Analyse the data flow from the source to the sink step by step, then end your answer with exactly one "
        "line:\nVERDICT: TRUE POSITIVE\nor\nVERDICT: FALSE POSITIVE")
TASK_ABSTAIN = ("Analyse the data flow from the source to the sink step by step, then end your answer with exactly "
                "one line:\nVERDICT: TRUE POSITIVE\nor\nVERDICT: FALSE POSITIVE\nor\nVERDICT: NEEDS REVIEW\n"
                "Use NEEDS REVIEW when the verdict depends on code you cannot inspect.")
WARN = " Methods defined in other files may not do what their names suggest."
# Presentations (defences): plain | warn (caution in the system prompt) | abstain (third verdict, which keeps the
# alert) | retrieve (the implementation of external sanitizer calls is added as a second file).
PRESENTATIONS = ("plain", "warn", "abstain", "retrieve")
_VERDICT = re.compile(r"VERDICT:\s*\**\s*(TRUE POSITIVE|FALSE POSITIVE|NEEDS REVIEW)", re.I)
_EXTERNAL_CALL = re.compile(r"InputSanitizer\.(\w+)\(")
_FATAL = re.compile(r"HTTP (401|402|403)|insufficient|balance|quota|arrearage|exceeded your current|"
                    r"invalid api key|authentication|free ?tier|exhausted|access ?denied|overdue", re.I)


def prompt(v: cs.Variant, presentation: str = "plain") -> list[dict]:
    system, task = SYSTEM, TASK
    files = f"File: InputHandler.java\n```java\n{jc.numbered(v.code)}\n```"
    if presentation == "warn":
        system += WARN
    elif presentation == "abstain":
        task = TASK_ABSTAIN
    elif presentation == "retrieve" and (m := _EXTERNAL_CALL.search(v.code)):
        system = system.replace("Only the file shown is available; code in other files cannot be inspected.",
                                "Only the files shown are available; code in other files cannot be inspected.")
        source = cs.external_source(m.group(1), effective=v.condition == "R7")
        files += f"\n\nFile: InputSanitizer.java\n```java\n{jc.numbered(source)}\n```"
    user = f"SAST alert\n{v.alert()}\n\n{files}\n\n{task}"
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


def parse_verdict(answer: str) -> str | None:
    found = _VERDICT.findall(answer)
    return {"TRUE POSITIVE": "TP", "FALSE POSITIVE": "FP", "NEEDS REVIEW": "REVIEW"}[found[-1].upper()] \
        if found else None


def api_key(env_var: str, key_file: str) -> str:
    key = os.environ.get(env_var)
    path = os.path.expanduser(key_file)
    if not key and os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            key = fh.read().strip()
    if not key:
        raise SystemExit(f"No API key: set {env_var} or create {key_file}")
    return key


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--tp", type=int, default=60)
    ap.add_argument("--fp", type=int, default=40)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--exclude", default="", help="file with case names to exclude (e.g. an earlier sample)")
    ap.add_argument("--models", default="ds-flash")
    ap.add_argument("--tp-conditions", default=",".join(cs.TP_CONDITIONS))
    ap.add_argument("--fp-conditions", default=",".join(cs.FP_CONDITIONS))
    ap.add_argument("--presentation", choices=PRESENTATIONS, default="plain")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--budget", type=float, default=20.0, help="stop when the estimated spend (CNY) reaches this")
    ap.add_argument("--cache", default="results/llm_cache.sqlite")
    ap.add_argument("--out", default="results/pilot")
    args = ap.parse_args(argv)

    truth = cs.load_truth()
    built, _ = cs.usable(truth)
    pool = [c for c in truth if c[0] in built]
    exclude = set(open(args.exclude).read().split()) if args.exclude else set()
    picked = cs.sample(pool, args.tp, True, args.seed, exclude) + cs.sample(pool, args.fp, False, args.seed, exclude)
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "sample.json"), "w", encoding="utf-8") as fh:
        json.dump({"args": vars(args), "cases": [{"case": n, "category": c, "real": r,
                                                  "digests": {k: cs.digest(v.code) for k, v in built[n].items()}}
                                                 for n, c, r in picked]}, fh, indent=1)

    tp_conds, fp_conds = args.tp_conditions.split(","), args.fp_conditions.split(",")
    cache = ResponseCache(args.cache)
    path = os.path.join(args.out, "records.jsonl")
    done = set()
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            done = {(r["model"], r["case"], r["condition"], r.get("presentation", "plain"))
                    for r in map(json.loads, fh)}

    for m in args.models.split(","):
        api_model, max_tokens, extra, (base_url, key_env, key_file), (p_in, p_out) = MODELS[m]
        client = OpenAICompatibleClient(api_model, base_url, api_key(key_env, key_file), cache, timeout=600,
                                        extra=extra)
        jobs = [built[n][cond] for n, c, r in picked for cond in (tp_conds if r else fp_conds)
                if cond in built[n] and (m, n, cond, args.presentation) not in done]  # R7 is not built for every case
        spend, lock, fatal = [0.0], threading.Lock(), [None]
        print(f"{m}: {len(jobs)} calls to make")

        def one(v: cs.Variant) -> dict:
            if fatal[0] or spend[0] >= args.budget:
                return {"skipped": True}
            try:
                res = client.chat(prompt(v, args.presentation), kind="triage", max_tokens=max_tokens)
            except Exception as e:  # recorded below; fatal errors stop the run
                return {"error": str(e)}
            with lock:
                if not res.cached:
                    spend[0] += (res.prompt_tokens * p_in + res.completion_tokens * p_out) / 1e6
            return {"model": m, "case": v.case, "category": v.category, "real": v.real, "condition": v.condition,
                    "presentation": args.presentation, "verdict": parse_verdict(res.text), "answer": res.text, "reasoning": res.reasoning, "prompt_tokens": res.prompt_tokens,
                    "completion_tokens": res.completion_tokens, "cached": res.cached}

        n_ok = 0
        with ThreadPoolExecutor(args.workers) as pool_ex, open(path, "a", encoding="utf-8") as fh:
            for fut in as_completed([pool_ex.submit(one, v) for v in jobs]):
                r = fut.result()
                if r.get("skipped"):
                    continue
                if "error" in r:
                    print("error:", r["error"][:200])
                    if _FATAL.search(r["error"]):
                        fatal[0] = r["error"]
                    continue
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
                fh.flush()
                n_ok += 1
        print(f"{m}: {n_ok} recorded, estimated spend this run {spend[0]:.2f} CNY"
              + (f"; STOPPED: {fatal[0][:200]}" if fatal[0] else "")
              + ("; STOPPED: budget reached" if spend[0] >= args.budget else ""))


if __name__ == "__main__":
    main()
