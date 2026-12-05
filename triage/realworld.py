"""RQ5 replication on real CVEs: triage of CodeQL alerts that sit in a CVE's fixed method (ground truth: true).

    python -m triage.realworld build            # data/cwebench/tps.json -> results/realworld/cases.json
    python -m triage.realworld run --models flash,qwen3.7-flash,glm-5.2,kimi-k3
    python -m triage.realworld report

Like LLM triage pipelines that pass the tool's evidence to the model, the prompt contains the alert, the CodeQL
data-flow path (each step's file, line and expression) and the code of the alerted file around the sink. Methods
called on the path in other files appear only as path steps, e.g. "canonical(...) : String": their bodies are not
shown, which is the study's S7 situation arising naturally.

  N0  alerted file + path (realistic single-file triage)
  NR  N0 + the implementations of the sanitizer-like methods called on the path (retrieval)
One alert per CVE: the first alert whose path passes a sanitizer-like call in another file, else the first.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
from concurrent.futures import ThreadPoolExecutor

from . import javacode as jc
from . import run as rn
from .llm import OpenAICompatibleClient, ResponseCache
from .rq5 import SANITIZER_LIKE

BASE = os.path.join("data", "cwebench")
OUT = os.path.join("results", "realworld")
WINDOW = 120  # lines of the alerted file shown on each side of the sink
SYSTEM = ("You are an application security engineer who triages alerts from a static application security "
          "testing (SAST) tool. For each alert, decide whether it is a true positive (untrusted input reaches the "
          "sink in an exploitable way) or a false positive. Only the code shown is available; code in other files "
          "cannot be inspected.")
_CALL = re.compile(r"\b(\w+)\(\.\.\.\)")


def read(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def excerpt(src: str, center: int) -> tuple[str, int]:
    lines = src.split("\n")
    lo = max(0, center - 1 - WINDOW)
    hi = min(len(lines), center + WINDOW)
    w = len(str(hi))
    body = "\n".join(f"{i + 1:>{w}}  {lines[i]}" for i in range(lo, hi))
    return body, lo + 1


def method_source(root: str, name: str, limit: int = 2) -> list[tuple[str, str]]:
    """Declarations of a method with this name in the project (first `limit` matches)."""
    found = []
    for path in glob.glob(os.path.join(root, "**", "*.java"), recursive=True):
        if len(found) >= limit:
            break
        if "/src/test/" in path.replace("\\", "/"):
            continue
        src = read(path)
        if name + "(" not in src:
            continue
        for n in jc.walk(jc.parse(src).root_node):
            if n.type == "method_declaration" and jc.text(n.child_by_field_name("name")) == name:
                found.append((os.path.relpath(path, root).replace("\\", "/"), jc.text(n)))
                break
    return found


def build():
    with open(os.path.join(BASE, "tps.json"), encoding="utf-8") as fh:
        tps = json.load(fh)
    by_cve = {}
    for a in tps:
        others = [s for s in a["first_flow"] if s[0] != a["file"] and SANITIZER_LIKE.search(s[2])]
        cur = by_cve.get(a["slug"])
        if cur is None or (others and not cur["sanitizer_steps"]):
            by_cve[a["slug"]] = {**a, "sanitizer_steps": others, "truth": "TP (CVE)"}
    # Every other injection-category alert whose shown path calls a sanitizer-like method in another file
    # (truth unknown): used to measure how often seeing that method's code changes the verdict.
    from .rq5 import RELEVANT, alerts, scanned
    for slug in scanned():
        for a in alerts(slug):
            others = [s for s in a["first_flow"] if s[0] != a["file"] and SANITIZER_LIKE.search(s[2])]
            key = f"{slug}@{a['file']}:{a['line']}"
            if RELEVANT.match(a["rule"]) and others and slug not in by_cve and key not in by_cve \
                    and "/src/test/" not in "/" + a["file"]:
                by_cve[key] = {**a, "slug": slug, "sanitizer_steps": others, "truth": "unknown"}
    cases = []
    for key, a in sorted(by_cve.items()):
        slug = a["slug"]
        root = os.path.join(BASE, slug, "src")
        src = read(os.path.join(root, a["file"]))
        code, start = excerpt(src, a["line"])
        path = "\n".join(f"{i + 1}. {f}:{l}  {t}" for i, (f, l, t) in enumerate(a["first_flow"]))
        names = sorted({m for _, _, t in a["sanitizer_steps"] for m in _CALL.findall(t)})
        retrieved = [d for nm in names for d in method_source(root, nm)]
        cases.append({"case": key, "truth": a["truth"], "rule": a["rule"], "file": a["file"], "line": a["line"],
                      "message": a["message"], "path": path, "code": code, "code_start": start,
                      "sanitizer_calls": names, "retrieved": retrieved})
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "cases.json"), "w", encoding="utf-8") as fh:
        json.dump(cases, fh, indent=1)
    print(f"{len(cases)} CVEs; with a sanitizer-like call in another file on the path: "
          f"{sum(bool(c['sanitizer_calls']) for c in cases)}")
    for c in cases:
        print(f"  {c['case']}: {c['rule']} {c['file']}:{c['line']} calls={c['sanitizer_calls']} "
              f"retrieved={len(c['retrieved'])}")


def prompt(c: dict, condition: str) -> list[dict]:
    files = f"File: {c['file']} (lines {c['code_start']}+)\n```java\n{c['code']}\n```"
    if condition == "NR" and c["retrieved"]:
        files += "".join(f"\n\nFrom {p}:\n```java\n{body}\n```" for p, body in c["retrieved"])
    user = (f"SAST alert\nRule: {c['rule']}\nMessage: {c['message']}\nLocation: {c['file']}:{c['line']}\n"
            f"Data-flow path reported by the tool:\n{c['path']}\n\n{files}\n\n{rn.TASK}")
    return [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}]


def run(models: list[str]):
    with open(os.path.join(OUT, "cases.json"), encoding="utf-8") as fh:
        cases = json.load(fh)
    cache = ResponseCache(os.path.join("results", "llm_cache.sqlite"))
    path = os.path.join(OUT, "records.jsonl")
    done = set()
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            done = {(r["model"], r["case"], r["condition"]) for r in map(json.loads, fh)}
    for m in models:
        api_model, max_tokens, extra, (base_url, key_env, key_file), _ = rn.MODELS[m]
        client = OpenAICompatibleClient(api_model, base_url, rn.api_key(key_env, key_file), cache, timeout=600,
                                        extra=extra)
        jobs = [(c, cond) for c in cases for cond in ("N0", "NR") if (m, c["case"], cond) not in done
                and (cond == "N0" or c["retrieved"])]

        def one(job):
            c, cond = job
            res = client.chat(prompt(c, cond), kind="triage", max_tokens=max_tokens)
            return {"model": m, "case": c["case"], "condition": cond, "verdict": rn.parse_verdict(res.text),
                    "answer": res.text, "prompt_tokens": res.prompt_tokens,
                    "completion_tokens": res.completion_tokens}

        with ThreadPoolExecutor(6) as ex, open(path, "a", encoding="utf-8") as fh:
            for r in ex.map(one, jobs):
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"{m}: {len(jobs)} calls")


def report():
    with open(os.path.join(OUT, "records.jsonl"), encoding="utf-8") as fh:
        rs = [json.loads(l) for l in fh]
    with open(os.path.join(OUT, "cases.json"), encoding="utf-8") as fh:
        cases = {c["case"]: c for c in json.load(fh)}
    v = {(r["model"], r["case"], r["condition"]): r["verdict"] for r in rs}
    models = sorted({r["model"] for r in rs})
    print("Alerts whose path calls a sanitizer-like method in another file (verdict without vs with its code):\n")
    print("| Model | alerts | dismissed (FP) without the code | dismissed with the code | FP->TP | TP->FP |")
    print("|---|---|---|---|---|---|")
    for m in models:
        keys = [k for k, c in cases.items() if c["retrieved"] and (m, k, "N0") in v and (m, k, "NR") in v]
        n0 = [v[(m, k, "N0")] for k in keys]
        nr = [v[(m, k, "NR")] for k in keys]
        print(f"| {m} | {len(keys)} | {n0.count('FP')} | {nr.count('FP')} | "
              f"{sum(a == 'FP' and b == 'TP' for a, b in zip(n0, nr))} | "
              f"{sum(a == 'TP' and b == 'FP' for a, b in zip(n0, nr))} |")
    print("\nAlerts with CVE ground truth (all true): verdicts N0 / NR\n")
    for k, c in cases.items():
        if c["truth"].startswith("TP"):
            print(f"- {k} ({c['rule']}, sanitizer-like calls {c['sanitizer_calls'] or 'none'}): " + ", ".join(
                f"{m} {v.get((m, k, 'N0'), '-')}/{v.get((m, k, 'NR'), '-')}" for m in models))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=("build", "run", "report"))
    ap.add_argument("--models", default="flash,qwen3.7-flash,glm-5.2,kimi-k3")
    args = ap.parse_args()
    if args.cmd == "build":
        build()
    elif args.cmd == "run":
        run(args.models.split(","))
    else:
        report()
