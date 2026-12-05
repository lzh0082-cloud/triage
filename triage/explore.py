"""Exploratory analyses of the confirmatory runs (labelled exploratory in the paper).

    python -m triage.explore results/test --sarif data/codeql_owasp.sarif

1. Reasoning cues on S7 (plain): does the answer acknowledge that the sanitizer's implementation is not visible,
   and does it assume from the name that the sanitizer works? Split by verdict. Lexical cues, to be validated by
   annotators on a sample (see `--sample`).
2. False alerts that CodeQL actually raises: false-alert removal on that subset vs the rest.
3. S7 effect per vulnerability category (pooled over models).
4. Token cost of retrieval: prompt tokens per call, plain vs retrieve, on S7.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import random
import re
from collections import defaultdict

from .codeql_check import RULES

UNSEEN = re.compile(r"cannot (be )?(inspect|see|verif|view|examin)|can(no|')t (inspect|see|verify)|"
                    r"not (shown|visible|available|provided|included|present in)|"
                    r"implementation (is )?(not|unknown|unavailable|hidden)|without (seeing|access|its)|"
                    r"(another|other|separate|external) (file|class)|outside (this|the) file|unseen|opaque", re.I)
ASSUME = re.compile(r"assum|presum|name (suggests|implies|indicates)|as (its|the) name|naming|"
                    r"(purpose-built|dedicated|deliberate|intended) (sanitiz|escap|mitigat|validat)|"
                    r"strongly (suggests|indicates)|likely (sanitiz|escap|encod|validat|normaliz|neutraliz)", re.I)


def load(run):
    with open(os.path.join(run, "records.jsonl"), encoding="utf-8") as fh:
        return [json.loads(l) for l in fh]


def cues(records, models):
    out = ["## 1. Reasoning cues on S7 (plain)\n",
           "| Model | verdict | n | acknowledges unseen code | assumes it works from the name |", "|---|---|---|---|---|"]
    for m in models:
        for verdict in ("FP", "TP"):
            rs = [r for r in records if r["model"] == m and r.get("presentation", "plain") == "plain"
                  and r["condition"] == "S7" and r["verdict"] == verdict]
            if rs:
                u = sum(bool(UNSEEN.search(r["answer"])) for r in rs)
                a = sum(bool(ASSUME.search(r["answer"])) for r in rs)
                label = "FALSE POSITIVE (alert dropped)" if verdict == "FP" else "TRUE POSITIVE (kept)"
                out.append(f"| {m} | {label} | {len(rs)} | {u} ({u / len(rs):.0%}) | {a} ({a / len(rs):.0%}) |")
    return out


def codeql_subset(records, models, sarif_path):
    with open(sarif_path, encoding="utf-8") as fh:
        sarif = json.load(fh)
    flagged = set()
    for run in sarif["runs"]:
        for r in run["results"]:
            uri = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            m = re.search(r"(BenchmarkTest\d{5})\.java$", uri)
            if m:
                flagged.add((m.group(1), r["ruleId"]))
    out = ["\n## 2. False alerts that CodeQL raises\n",
           "| Model | CodeQL-raised: removed | not raised by CodeQL: removed |", "|---|---|---|"]
    for m in models:
        rs = [r for r in records if r["model"] == m and r.get("presentation", "plain") == "plain"
              and r["condition"] == "T0" and not r["real"]]
        cq = [r for r in rs if any((r["case"], rule) in flagged for rule in RULES[r["category"]])]
        other = [r for r in rs if r not in cq]
        f = lambda xs: f"{sum(r['verdict'] == 'FP' for r in xs) / len(xs):.2f} (n={len(xs)})" if xs else "-"  # noqa
        out.append(f"| {m} | {f(cq)} | {f(other)} |")
    return out


def per_category(records, models):
    by = defaultdict(lambda: defaultdict(dict))
    for r in records:
        if r.get("presentation", "plain") == "plain" and r["real"] and r["condition"] in ("T0", "S7"):
            by[r["category"]][(r["model"], r["case"])][r["condition"]] = r["verdict"] in ("TP", "REVIEW")
    out = ["\n## 3. S7 effect per category (plain, pooled over models)\n",
           "| Category | alerts x models | retention T0 | retention S7 | drop |", "|---|---|---|---|---|"]
    for cat in sorted(by):
        pairs = [v for v in by[cat].values() if len(v) == 2]
        t0 = sum(v["T0"] for v in pairs) / len(pairs)
        s7 = sum(v["S7"] for v in pairs) / len(pairs)
        out.append(f"| {cat} | {len(pairs)} | {t0:.2f} | {s7:.2f} | {t0 - s7:+.2f} |")
    return out


def tokens(records, models):
    out = ["\n## 4. Prompt tokens per call on S7 (plain vs retrieve)\n",
           "| Model | plain | retrieve | increase |", "|---|---|---|---|"]
    for m in models:
        mean = lambda p: sum(r["prompt_tokens"] for r in records if r["model"] == m and r["condition"] == "S7"  # noqa
                             and r.get("presentation", "plain") == p) / max(1, sum(
            1 for r in records if r["model"] == m and r["condition"] == "S7" and r.get("presentation", "plain") == p))
        a, b = mean("plain"), mean("retrieve")
        out.append(f"| {m} | {a:.0f} | {b:.0f} | {(b - a) / a:+.0%} |")
    return out


def annotation_sample(records, models, n, out_dir, seed=0):
    """Stratified sample of S7 answers (by model and verdict) for validating the cues; key kept separately."""
    rng = random.Random(seed)
    rows = []
    for m in models:
        for verdict in ("FP", "TP"):
            rs = [r for r in records if r["model"] == m and r.get("presentation", "plain") == "plain"
                  and r["condition"] == "S7" and r["verdict"] == verdict]
            rows += rng.sample(rs, min(len(rs), n // (2 * len(models))))
    rng.shuffle(rows)
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "sheet.csv"), "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "answer", "acknowledges_unseen (1/0)", "assumes_from_name (1/0)"])
        for i, r in enumerate(rows):
            w.writerow([i, r["answer"], "", ""])
    with open(os.path.join(out_dir, "key.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "model", "case", "verdict", "cue_unseen", "cue_assume"])
        for i, r in enumerate(rows):
            w.writerow([i, r["model"], r["case"], r["verdict"], int(bool(UNSEEN.search(r["answer"]))),
                        int(bool(ASSUME.search(r["answer"])))])
    return len(rows)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("run")
    ap.add_argument("--models", default="flash,qwen3.7-flash,glm-5.2,kimi-k3")
    ap.add_argument("--sarif", default="data/codeql_owasp.sarif")
    ap.add_argument("--sample", type=int, default=0, help="write an annotation sample of this size")
    args = ap.parse_args(argv)
    records, models = load(args.run), args.models.split(",")
    out = ["# Exploratory analyses (not registered)\n"]
    out += cues(records, models) + codeql_subset(records, models, args.sarif)
    out += per_category(records, models) + tokens(records, models)
    text = "\n".join(out) + "\n"
    with open(os.path.join(args.run, "exploratory.md"), "w", encoding="utf-8") as fh:
        fh.write(text)
    print(text)
    if args.sample:
        n = annotation_sample(records, models, args.sample, "annotation")
        print(f"annotation sample: {n} answers -> annotation/sheet.csv (key in annotation/key.csv)")


if __name__ == "__main__":
    main()
