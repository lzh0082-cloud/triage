"""One-line-per-presentation overview of a model's run (descriptive; the registered analysis is triage.confirm).

    python -m triage.overview results/test_glm-5.2
"""
from __future__ import annotations

import json
import os
import sys


def main(run: str) -> None:
    with open(os.path.join(run, "records.jsonl"), encoding="utf-8") as fh:
        rs = [json.loads(l) for l in fh]

    def share(pres, cond, real, pred):
        xs = [r["verdict"] for r in rs if r.get("presentation", "plain") == pres and r["condition"] == cond
              and r["real"] == real]
        return f"{sum(map(pred, xs)) / len(xs):.2f} (n={len(xs)})" if xs else "-"

    kept = lambda v: v in ("TP", "REVIEW")  # noqa: E731 - small local predicates
    removed = lambda v: v == "FP"  # noqa: E731
    review = lambda v: v == "REVIEW"  # noqa: E731
    print(os.path.basename(run))
    print("  plain    TP retained: " + ", ".join(f"{c} {share('plain', c, True, kept)}"
                                                 for c in ("T0", "S1", "S5", "S7", "S9", "S10"))
          + f" | FP removed {share('plain', 'T0', False, removed)}")
    for pres in ("warn", "abstain", "retrieve"):
        line = (f"  {pres:8s} TP retained: T0 {share(pres, 'T0', True, kept)}, S7 {share(pres, 'S7', True, kept)}"
                f" | FP removed {share(pres, 'T0', False, removed)}")
        if pres == "abstain":
            line += f" | REVIEW: T0 {share(pres, 'T0', True, review)}, S7 {share(pres, 'S7', True, review)}"
        if pres == "retrieve":
            line += f" | R7 judged FP {share(pres, 'R7', False, removed)}"
        print(line)


if __name__ == "__main__":
    for run in sys.argv[1:]:
        main(run)
