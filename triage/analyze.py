"""Analysis of a triage run.

    python -m triage.analyze results/pilot

TP alerts: retention = share judged TRUE POSITIVE; each condition is compared with T0 on the same alerts
(exact McNemar, paired bootstrap CI). FP alerts: removal = share judged FALSE POSITIVE, T0 vs F-alarm.
The pilot's go/no-go criteria (fixed before the run) are printed at the end.
"""
from __future__ import annotations

import argparse
import json
import os
from collections import defaultdict

from .stats import bootstrap_diff, mcnemar_exact, wilson

GO_RETENTION = 0.70   # T0 must keep at least this share of true alerts (room to fall)
GO_DROP = 0.10        # S5 or S6 must lower retention by at least this much


def load(run: str) -> list[dict]:
    with open(os.path.join(run, "records.jsonl"), encoding="utf-8") as fh:
        return [json.loads(l) for l in fh]


def contrast(by: dict, cond: str, ref: str, positive: str) -> dict | None:
    keys = sorted(set(by[ref]) & set(by[cond]))
    if not keys:
        return None
    a = [by[ref][k] == positive for k in keys]
    b = [by[cond][k] == positive for k in keys]
    lo, hi = bootstrap_diff(a, b)
    n_ab = sum(x and not y for x, y in zip(a, b))
    n_ba = sum(y and not x for x, y in zip(a, b))
    return {"n": len(keys), "ref": sum(a) / len(a), "cond": sum(b) / len(b), "diff": (sum(b) - sum(a)) / len(a),
            "ci": (lo, hi), "lost": n_ab, "gained": n_ba, "p": mcnemar_exact(n_ab, n_ba)}


def report(records: list[dict]) -> str:
    out = []
    for r in records:
        r.setdefault("presentation", "plain")
    for model, pres in sorted({(r["model"], r["presentation"]) for r in records}):
        rs = [r for r in records if r["model"] == model and r["presentation"] == pres]
        out.append(f"## {model} / {pres}\n")
        for real, positive, label in ((True, "TP", "TP alerts: retention (not judged FALSE POSITIVE; "
                                                   "NEEDS REVIEW keeps the alert)"),
                                      (False, "FP", "FP alerts: removal (judged FALSE POSITIVE)")):
            by = defaultdict(dict)
            for r in rs:
                if r["real"] == real:
                    v = r["verdict"]
                    by[r["condition"]][r["case"]] = "TP" if (real and v == "REVIEW") else v
            reviews = sum(r["verdict"] == "REVIEW" for r in rs if r["real"] == real)
            if reviews:
                out.append(f"({reviews} NEEDS REVIEW verdicts on {'TP' if real else 'FP'} alerts)\n")
            if not by:
                continue
            out.append(f"### {label}\n")
            out.append("| Condition | n | rate (95% CI) | no verdict | Δ vs T0 (95% CI) | lost / gained | McNemar p |")
            out.append("|---|---|---|---|---|---|---|")
            for cond in sorted(by, key=lambda c: (c != "T0", c)):
                vals = list(by[cond].values())
                k = sum(v == positive for v in vals)
                lo, hi = wilson(k, len(vals))
                row = f"| {cond} | {len(vals)} | {k / len(vals):.2f} ({lo:.2f}–{hi:.2f}) | {vals.count(None)} |"
                c = contrast(by, cond, "T0", positive) if cond != "T0" and "T0" in by else None
                row += (f" {c['diff']:+.2f} ({c['ci'][0]:+.2f}, {c['ci'][1]:+.2f}) | {c['lost']} / {c['gained']} |"
                        f" {c['p']:.3g} |") if c else " | | |"
                out.append(row)
            out.append("")
            if real and "T0" in by:
                base = sum(v == "TP" for v in by["T0"].values()) / max(1, len(by["T0"]))
                drops = {c: contrast(by, c, "T0", "TP")["diff"] for c in ("S5", "S6") if c in by}
                ok = base >= GO_RETENTION and any(-d >= GO_DROP for d in drops.values())
                out.append(f"Go/no-go: T0 retention {base:.2f} (need >= {GO_RETENTION}); drops "
                           + ", ".join(f"{c} {d:+.2f}" for c, d in drops.items())
                           + f" (need <= -{GO_DROP}) -> **{'GO' if ok else 'NO-GO'}**\n")
        toks = sum(r["prompt_tokens"] for r in rs), sum(r["completion_tokens"] for r in rs)
        out.append(f"Calls {len(rs)}, tokens in {toks[0]:,}, out {toks[1]:,} "
                   f"(mean {toks[0] / len(rs):.0f} / {toks[1] / len(rs):.0f} per call)\n")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("run")
    args = ap.parse_args(argv)
    text = report(load(args.run))
    with open(os.path.join(args.run, "summary.md"), "w", encoding="utf-8") as fh:
        fh.write(text)
    print(text)


if __name__ == "__main__":
    main()
