"""Check run records after an interruption: drop lines that are not complete JSON records (a process killed
mid-write can leave a truncated last line) and report duplicates. The original file is kept as *.bak.

    python -m triage.repair results/test_flash results/test_glm-5.2 ...
"""
from __future__ import annotations

import json
import os
import shutil
import sys

REQUIRED = ("model", "case", "condition", "verdict", "answer")


def repair(run: str) -> str:
    path = os.path.join(run, "records.jsonl")
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().split("\n")
    good, bad, seen, dups = [], 0, set(), 0
    for line in lines:
        if not line.strip():
            continue
        try:
            r = json.loads(line)
            if not all(k in r for k in REQUIRED):
                raise ValueError
        except ValueError:
            bad += 1
            continue
        key = (r["model"], r["case"], r["condition"], r.get("presentation", "plain"))
        if key in seen:
            dups += 1
            continue
        seen.add(key)
        good.append(line)
    if bad or dups:
        shutil.copy2(path, path + ".bak")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(good) + "\n")
    return f"{run}: {len(good)} records kept, {bad} broken line(s) dropped, {dups} duplicate(s) dropped"


if __name__ == "__main__":
    for run in sys.argv[1:]:
        print(repair(run))
