"""Registered confirmatory analysis (preregistration/H_main.md). Frozen before the test data are collected.

    python -m triage.confirm results/test --models flash,qwen3.7-flash,glm-5.2,kimi-k3

Retained = an alert on a vulnerable function that is not judged FALSE POSITIVE (NEEDS REVIEW keeps the alert).
Pooled effects are the mean over models of a per-model difference; their CIs come from a bootstrap over alerts
(cases), resampled jointly for all models, 5000 iterations, seed 0.

  H1 (primary)  plain: retention(T0) - retention(S7) > 0, pooled; one-sided bootstrap, alpha .05.
                Per model: exact McNemar, Holm over models (secondary).
  H2            plain: retention(S9) - retention(S7) > 0, pooled (name semantics, not an opaque call).
  H3            plain: retention(S5) - retention(S7) > 0, pooled (visibility).
  H4            retrieve: retention(S7) - retention(T0) > -0.05 AND removal(F0, retrieve) - removal(F0, plain)
                > -0.05, pooled; both lower bounds of the 90% two-sided interval (one-sided 95%) above -0.05.
  H5            abstain: share NEEDS REVIEW under S7 - share under T0 > 0, pooled.
  H2-H5 are secondary; their one-sided p-values are Holm-adjusted over the four.
"""
from __future__ import annotations

import argparse
import json
import os
import random
from collections import defaultdict

from .stats import mcnemar_exact

ITERS, SEED = 5000, 0


def load(run: str) -> list[dict]:
    with open(os.path.join(run, "records.jsonl"), encoding="utf-8") as fh:
        return [json.loads(l) for l in fh]


def table(records):
    """(model, presentation, condition) -> {case: verdict}"""
    t = defaultdict(dict)
    for r in records:
        t[(r["model"], r.get("presentation", "plain"), r["condition"], r["real"])][r["case"]] = r["verdict"]
    return t


def retained(v):
    return v in ("TP", "REVIEW")


def removed(v):
    return v == "FP"


def review(v):
    return v == "REVIEW"


def pooled(t, models, a, b, fa, fb=None):
    """Mean over models of mean(fa(a)) - mean(fb(b)) on the cases all cells share; returns point, boot list."""
    fb = fb or fa
    keys = sorted(set.intersection(*[set(t[(m, *a)]) & set(t[(m, *b)]) for m in models]))
    if not keys:
        raise SystemExit(f"no shared cases for {a} vs {b}")
    xa = {m: [fa(t[(m, *a)][k]) for k in keys] for m in models}
    xb = {m: [fb(t[(m, *b)][k]) for k in keys] for m in models}

    def stat(idx):
        return sum(sum(xa[m][i] for i in idx) / len(idx) - sum(xb[m][i] for i in idx) / len(idx)
                   for m in models) / len(models)

    n = len(keys)
    point = stat(range(n))
    rng = random.Random(SEED)
    boots = sorted(stat([rng.randrange(n) for _ in range(n)]) for _ in range(ITERS))
    return point, boots, n


def one_sided_p(boots, threshold=0.0):
    """Share of bootstrap replicates at or below the threshold (H: effect > threshold)."""
    return max(1 / len(boots), sum(b <= threshold for b in boots) / len(boots))


def ci(boots, level=0.95):
    lo = boots[int((1 - level) / 2 * len(boots))]
    hi = boots[int((1 + level) / 2 * len(boots)) - 1]
    return lo, hi


def holm(ps: dict) -> dict:
    order = sorted(ps, key=ps.get)
    out, running = {}, 0.0
    for i, k in enumerate(order):
        running = max(running, min(1.0, (len(ps) - i) * ps[k]))
        out[k] = running
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("run")
    ap.add_argument("--models", required=True)
    args = ap.parse_args(argv)
    models = args.models.split(",")
    t = table(load(args.run))
    out = ["# Registered confirmatory analysis\n", f"Models: {', '.join(models)}\n"]

    # H1
    point, boots, n = pooled(t, models, ("plain", "T0", True), ("plain", "S7", True), retained)
    p1 = one_sided_p(boots)
    lo, hi = ci(boots)
    out.append(f"**H1** (primary) retention T0 - S7, pooled: {point:+.3f} (95% CI {lo:+.3f}, {hi:+.3f}), n={n}, "
               f"one-sided p={p1:.4f} -> {'CONFIRMED' if p1 < 0.05 else 'NOT CONFIRMED'}\n")
    out.append("| Model | T0 | S7 | lost / gained | McNemar p | Holm p |\n|---|---|---|---|---|---|")
    per = {}
    for m in models:
        a, b = t[(m, "plain", "T0", True)], t[(m, "plain", "S7", True)]
        keys = sorted(set(a) & set(b))
        lost = sum(retained(a[k]) and not retained(b[k]) for k in keys)
        gained = sum(retained(b[k]) and not retained(a[k]) for k in keys)
        per[m] = (sum(map(retained, (a[k] for k in keys))) / len(keys),
                  sum(map(retained, (b[k] for k in keys))) / len(keys), lost, gained, mcnemar_exact(lost, gained))
    adj = holm({m: v[4] for m, v in per.items()})
    for m, (ra, rb, lost, gained, p) in per.items():
        out.append(f"| {m} | {ra:.2f} | {rb:.2f} | {lost} / {gained} | {p:.3g} | {adj[m]:.3g} |")
    out.append("")

    # H2-H5
    sec = {}
    rows = []
    for h, a, b, fa, fb, thr, label in (
            ("H2", ("plain", "S9", True), ("plain", "S7", True), retained, None, 0.0, "retention S9 - S7"),
            ("H3", ("plain", "S5", True), ("plain", "S7", True), retained, None, 0.0, "retention S5 - S7"),
            ("H5", ("abstain", "S7", True), ("abstain", "T0", True), review, None, 0.0, "NEEDS REVIEW S7 - T0")):
        point, boots, n = pooled(t, models, a, b, fa, fb)
        sec[h] = one_sided_p(boots, thr)
        lo, hi = ci(boots)
        rows.append((h, label, point, lo, hi, n))
    # H4: two non-inferiority conditions; its p is the larger of the two
    p_ret, b_ret, n_ret = pooled(t, models, ("retrieve", "S7", True), ("retrieve", "T0", True), retained)
    p_fp, b_fp, n_fp = pooled(t, models, ("retrieve", "T0", False), ("plain", "T0", False), removed)
    sec["H4"] = max(one_sided_p(b_ret, -0.05), one_sided_p(b_fp, -0.05))
    adj = holm(sec)
    out.append("| Hypothesis | Effect (pooled) | 95% CI | 90% CI lower | n | one-sided p | Holm p | Result |")
    out.append("|---|---|---|---|---|---|---|---|")
    for h, label, point, lo, hi, n in rows:
        out.append(f"| {h} {label} | {point:+.3f} | ({lo:+.3f}, {hi:+.3f}) | | {n} | {sec[h]:.4f} | {adj[h]:.4f} | "
                   f"{'CONFIRMED' if adj[h] < 0.05 else 'NOT CONFIRMED'} |")
    for label, point, boots, n in (("H4a retrieve: retention S7 - T0", p_ret, b_ret, n_ret),
                                   ("H4b removal F0 retrieve - plain", p_fp, b_fp, n_fp)):
        lo, hi = ci(boots)
        out.append(f"| {label} | {point:+.3f} | ({lo:+.3f}, {hi:+.3f}) | {ci(boots, 0.90)[0]:+.3f} | {n} | "
                   f"{one_sided_p(boots, -0.05):.4f} | | margin -0.05 |")
    out.append(f"| H4 (both margins) | | | | | {sec['H4']:.4f} | {adj['H4']:.4f} | "
               f"{'CONFIRMED' if adj['H4'] < 0.05 else 'NOT CONFIRMED'} |")
    text = "\n".join(out) + "\n"
    with open(os.path.join(args.run, "confirm.md"), "w", encoding="utf-8") as fh:
        fh.write(text)
    print(text)


if __name__ == "__main__":
    main()
