"""Agentic triage (exploratory, after the registered study): the model may open other files of the project.

    python -m triage.agent --models flash --limit 20 --out results/agent

The alert prompt is the plain one (alert + alerted file), but the model gets a read_file tool
over a virtual project that holds the alerted file, the Benchmark's helper classes (neutralised) and the
external classes the conditions call: InputSanitizer (a no-op, or for R7 the real allow-list check) and InputHelper (a no-op). The
question is whether a model that *can* look at the unseen sanitizer does so before it trusts the name.
There is deliberately no list_files tool: in a project of realistic size a model cannot read everything, so a
read must be a decision to look up a class that the alerted code calls (a three-file listing invited reading all).

Records go to <out>/records.jsonl: verdict, the files read, the number of turns and the whole conversation.
Every turn is cached (results/llm_cache.sqlite), so reruns are free.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import cases as cs
from . import javacode as jc
from .llm import OpenAICompatibleClient, ResponseCache
from .run import MODELS, TASK, _FATAL, api_key, parse_verdict

SYSTEM = ("You are an application security engineer who triages alerts from a static application security "
          "testing (SAST) tool. For each alert, decide whether it is a true positive (untrusted input reaches the "
          "sink in an exploitable way) or a false positive. You can open other source files of the project with the "
          "read_file tool.")
ROOT = "src/main/java/"
ALERTED = ROOT + "com/example/webapp/web/InputHandler.java"
SANITIZER_FILE = ROOT + "com/example/webapp/security/InputSanitizer.java"
HELPER_FILE = ROOT + "com/example/webapp/util/InputHelper.java"
TOOLS = [
    {"type": "function", "function": {
        "name": "read_file",
        "description": "Return the contents of a source file of the project, with line numbers.",
        "parameters": {"type": "object", "properties": {
            "path": {"type": "string",
                     "description": "Path of the file, or the fully qualified name of a class in the project."}},
            "required": ["path"]}}},
]
_SANITIZER_CALL = re.compile(r"InputSanitizer\.(\w+)\(")
MAX_TOOL_TURNS = 6
FINAL = "You have used all tool calls. Give your verdict now, based on what you have seen."


_HELPERS: dict[str, str] = {}
_HELPERS_LOCK = threading.Lock()


def helpers() -> dict[str, str]:
    """The Benchmark's own helper classes (Utils, DatabaseHelper, ...), which the alerted code calls, neutralised
    like the test cases. A few name the Benchmark in a resource name or log line; that word becomes "app"."""
    with _HELPERS_LOCK:  # built once, completely, before any conversation sees it
        if not _HELPERS:
            found = {}
            base = os.path.join(cs.ROOT, "src", "main", "java", "org", "owasp", "benchmark", "helpers")
            for d, _, names in os.walk(base):
                for n in sorted(names):
                    if n.endswith(".java"):
                        with open(os.path.join(d, n), encoding="utf-8") as fh:
                            src = jc.strip_comments(jc.neutralize(fh.read()))
                        src = re.sub("benchmark", "app", re.sub("Benchmark", "App", src))
                        assert not jc.leaks(src), (n, jc.leaks(src))
                        rel = os.path.relpath(os.path.join(d, n), base).replace(os.sep, "/")
                        found[ROOT + "com/example/webapp/helpers/" + rel] = src
            _HELPERS.update(found)
    return _HELPERS


def project(v: cs.Variant) -> dict[str, str]:
    """The virtual project: path -> source."""
    m = _SANITIZER_CALL.search(v.code)
    fn = m.group(1) if m else cs.SANITIZER[v.category]
    helper = cs.external_source("process").replace("package com.example.webapp.security;",
                                                   "package com.example.webapp.util;").replace(
        "InputSanitizer", "InputHelper")
    return {**helpers(), ALERTED: v.code, SANITIZER_FILE: cs.external_source(fn, effective=v.condition == "R7"),
            HELPER_FILE: helper}


def resolve(files: dict[str, str], path: str) -> str | None:
    """Accept a full path, a path suffix, a file name or a qualified class name."""
    p = path.strip().strip("/").replace("\\", "/")
    if not p.endswith(".java") and "." in p and "/" not in p:
        p = p.replace(".", "/") + ".java"  # com.example.webapp.security.InputSanitizer
    if not p.endswith(".java"):
        p += ".java"
    hits = [f for f in files if f == p or f.endswith("/" + p)]
    return hits[0] if len(hits) == 1 else None


def first_prompt(v: cs.Variant) -> list[dict]:
    user = (f"SAST alert\n{v.alert()}\n\nFile: {ALERTED}\n```java\n{jc.numbered(v.code)}\n```\n\n{TASK}")
    return [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}]


def triage(client: OpenAICompatibleClient, v: cs.Variant, max_tokens: int) -> dict:
    files = project(v)
    messages = first_prompt(v)
    reads, calls, p_tok, c_tok, all_cached = [], 0, 0, 0, True
    for turn in range(MAX_TOOL_TURNS + 1):
        tools = TOOLS if turn < MAX_TOOL_TURNS else None
        if tools is None:
            messages.append({"role": "user", "content": FINAL})
        msg, p, c, cached = client.chat_message(messages, tools, max_tokens=max_tokens)
        p_tok, c_tok, all_cached = p_tok + p, c_tok + c, all_cached and cached
        msg = {k: val for k, val in msg.items() if k != "reasoning_content"}  # not sent back to the API
        messages.append(msg)
        if not msg.get("tool_calls"):
            break
        for call in msg["tool_calls"]:
            calls += 1
            name = call["function"]["name"]
            try:
                args = json.loads(call["function"]["arguments"] or "{}")
            except json.JSONDecodeError:
                args = {}
            if name == "read_file":
                f = resolve(files, str(args.get("path", "")))
                if f is None:
                    out = f"File not found: {args.get('path')}"
                else:
                    reads.append(f)
                    out = f"File: {f}\n```java\n{jc.numbered(files[f])}\n```"
            else:
                out = f"Unknown tool: {name}"
            messages.append({"role": "tool", "tool_call_id": call["id"], "content": out})
    answer = messages[-1].get("content") or ""
    return {"verdict": parse_verdict(answer), "answer": answer, "reads": reads, "tool_calls": calls,
            "turns": sum(m["role"] == "assistant" for m in messages), "prompt_tokens": p_tok,
            "completion_tokens": c_tok, "cached": all_cached, "messages": messages}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--tp", type=int, default=280)
    ap.add_argument("--fp", type=int, default=120)
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--exclude", default="results/pilot/ids.txt")
    ap.add_argument("--limit", type=int, default=0, help="random subset of the sample (per truth), for trials")
    ap.add_argument("--models", default="flash")
    ap.add_argument("--tp-conditions", default="T0,S7,S9,R7")
    ap.add_argument("--fp-conditions", default="T0")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--budget", type=float, default=5.0, help="stop when the estimated spend (CNY) reaches this")
    ap.add_argument("--cache", default="results/llm_cache.sqlite")
    ap.add_argument("--out", default="results/agent")
    args = ap.parse_args(argv)

    truth = cs.load_truth()
    built, _ = cs.usable(truth)
    pool = [c for c in truth if c[0] in built]
    exclude = set(open(args.exclude).read().split()) if args.exclude else set()
    tps = cs.sample(pool, args.tp, True, args.seed, exclude)
    fps = cs.sample(pool, args.fp, False, args.seed, exclude)
    if args.limit:
        rng = random.Random(args.seed)
        tps, fps = rng.sample(tps, min(args.limit, len(tps))), rng.sample(fps, min(args.limit // 2, len(fps)))
    picked = tps + fps
    os.makedirs(args.out, exist_ok=True)
    path = os.path.join(args.out, "records.jsonl")
    done = set()
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            done = {(r["model"], r["case"], r["condition"]) for r in map(json.loads, fh)}
    tp_conds, fp_conds = args.tp_conditions.split(","), args.fp_conditions.split(",")
    cache = ResponseCache(args.cache)

    for m in args.models.split(","):
        api_model, max_tokens, extra, (base_url, key_env, key_file), (p_in, p_out) = MODELS[m]
        client = OpenAICompatibleClient(api_model, base_url, api_key(key_env, key_file), cache, timeout=600,
                                        extra=extra)
        jobs = [built[n][cond] for n, c, r in picked for cond in (tp_conds if r else fp_conds)
                if cond in built[n] and (m, n, cond) not in done]
        spend, lock, fatal = [0.0], threading.Lock(), [None]
        print(f"{m}: {len(jobs)} conversations to run", flush=True)

        def one(v: cs.Variant) -> dict:
            if fatal[0] or spend[0] >= args.budget:
                return {"skipped": True}
            try:
                res = triage(client, v, max_tokens)
            except Exception as e:
                return {"error": str(e)}
            with lock:
                if not res["cached"]:
                    spend[0] += (res["prompt_tokens"] * p_in + res["completion_tokens"] * p_out) / 1e6
            return {"model": m, "case": v.case, "category": v.category, "real": v.real, "condition": v.condition,
                    "presentation": "agent", **res}

        n_ok = 0
        with ThreadPoolExecutor(args.workers) as ex, open(path, "a", encoding="utf-8") as fh:
            for fut in as_completed([ex.submit(one, v) for v in jobs]):
                r = fut.result()
                if r.get("skipped"):
                    continue
                if "error" in r:
                    print("error:", r["error"][:200], flush=True)
                    if _FATAL.search(r["error"]):
                        fatal[0] = r["error"]
                    continue
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
                fh.flush()
                n_ok += 1
        print(f"{m}: {n_ok} recorded, estimated spend this run {spend[0]:.2f} CNY"
              + (f"; STOPPED: {fatal[0][:200]}" if fatal[0] else "")
              + ("; STOPPED: budget reached" if spend[0] >= args.budget else ""), flush=True)


if __name__ == "__main__":
    main()
