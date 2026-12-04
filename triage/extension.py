"""Exploratory extension after the registered study: reasoning modes and agentic triage. Not registered.

    python -m triage.extension results/test results/ext_ds-reasoner results/ext_qwen3.7-flash-think \
        results/agent_flash results/agent_qwen3.7-flash results/agent_glm-5.2 results/agent_kimi-k3

Same definitions as the registered analysis (triage.confirm): retained = not judged FALSE POSITIVE (a missing
verdict counts as not retained), removed = judged FALSE POSITIVE. Per-model differences are paired on alerts;
CIs are percentile bootstraps over alerts (5000 iterations, seed 0) and p-values exact McNemar.
"""
from __future__ import annotations

import argparse
import random
import sys

from .confirm import load, removed, retained, table
from .stats import mcnemar_exact, wilson

ITERS, SEED = 5000, 0
# Reasoning mode -> the same model without it (registered run).
PAIRS = {"ds-reasoner": "flash", "qwen3.7-flash-think": "qwen3.7-flash"}
AGENT_CONDS = ("T0", "S7", "S9", "R7")


def boot_ci(a: list[int], b: list[int]) -> tuple[float, float]:
    """95% CI of mean(a) - mean(b), paired."""
    n, rng = len(a), random.Random(SEED)
    d = sorted(sum(a[i] - b[i] for i in idx) / n
               for idx in ([rng.randrange(n) for _ in range(n)] for _ in range(ITERS)))
    return d[int(0.025 * ITERS)], d[int(0.975 * ITERS) - 1]


def paired(x: dict, y: dict, fx, fy=None):
    """Paired difference mean(fx(x)) - mean(fy(y)) on shared cases: (diff, ci, n, p, lost, gained)."""
    fy = fy or fx
    keys = sorted(set(x) & set(y))
    a, b = [int(fx(x[k])) for k in keys], [int(fy(y[k])) for k in keys]
    lost, gained = sum(i > j for i, j in zip(a, b)), sum(i < j for i, j in zip(a, b))
    return sum(a) / len(a) - sum(b) / len(b), boot_ci(a, b), len(keys), mcnemar_exact(lost, gained), lost, gained


def share(cell: dict, f) -> str:
    k, n = sum(bool(f(v)) for v in cell.values()), len(cell)
    lo, hi = wilson(k, n)
    return f"{k / n:.2f} [{lo:.2f},{hi:.2f}]" if n else "-"


def fmt(d) -> str:
    diff, (lo, hi), n, p, lost, gained = d
    return f"{diff:+.2f} [{lo:+.2f},{hi:+.2f}] | {n} | {lost}/{gained} | {p:.2g}"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+")
    ap.add_argument("--out", default="results/extension.md")
    args = ap.parse_args(argv)
    records = [r for run in args.runs for r in load(run)]
    t = table(records)
    models = sorted({k[0] for k in t})
    out = ["# Exploratory extension (not registered)\n",
           "Retained = not judged FALSE POSITIVE; missing verdicts count as not retained. Brackets: 95% CIs "
           "(Wilson for shares, paired bootstrap over alerts for differences). lost/gained: alerts retained in the "
           "first cell and not the second / the reverse; p: exact McNemar.\n"]

    # 1. Reasoning modes, plain presentation.
    out += ["## 1. Reasoning modes (plain)\n",
            "| Model | T0 | S5 | S7 | S9 | F0 removed | no verdict (TP alerts) |", "|---|---|---|---|---|---|---|"]
    for m in models:
        if (m, "plain", "S7", True) not in t:
            continue
        cells = [share(t.get((m, "plain", c, True), {}), retained) for c in ("T0", "S5", "S7", "S9")]
        f0 = share(t.get((m, "plain", "T0", False), {}), removed)
        miss = sum(v is None for c in ("T0", "S5", "S7", "S9") for v in t.get((m, "plain", c, True), {}).values())
        out.append(f"| {m} | " + " | ".join(cells) + f" | {f0} | {miss} |")
    out += ["", "| Model | effect | difference [95% CI] | n | lost/gained | p |", "|---|---|---|---|---|---|"]
    for m in models:
        if (m, "plain", "S7", True) not in t:
            continue
        for a, b, label in (("T0", "S7", "retention T0 - S7"), ("S9", "S7", "retention S9 - S7"),
                            ("S5", "S7", "retention S5 - S7")):
            if (m, "plain", a, True) in t:
                out.append(f"| {m} | {label} | " + fmt(paired(t[(m, "plain", a, True)], t[(m, "plain", b, True)],
                                                             retained)) + " |")
    out += ["", "Reasoning mode vs the same model without it (same alerts):\n",
            "| Reasoning model | vs | condition | difference [95% CI] | n | lost/gained | p |",
            "|---|---|---|---|---|---|---|"]
    for think, base in PAIRS.items():
        for c in ("T0", "S7"):
            x, y = t.get((think, "plain", c, True)), t.get((base, "plain", c, True))
            if x and y:
                out.append(f"| {think} | {base} | retention {c} | " + fmt(paired(x, y, retained)) + " |")
        x, y = t.get((think, "plain", "T0", False)), t.get((base, "plain", "T0", False))
        if x and y:
            out.append(f"| {think} | {base} | F0 removed | " + fmt(paired(x, y, removed)) + " |")

    # 2. Agentic triage.
    agent = [r for r in records if r.get("presentation") == "agent"]
    if agent:
        out += ["\n## 2. Agentic triage (read_file tool)\n",
                "R7: the unseen method really sanitizes, so the correct verdict is FALSE POSITIVE (column: removed). "
                "read: share of conversations that opened InputSanitizer (S7, R7) or InputHelper (S9).\n",
                "| Model | T0 kept | S7 kept | S7 read | S9 kept | S9 read | R7 removed | R7 read | F0 removed | "
                "tool calls (S7) |", "|---|---|---|---|---|---|---|---|---|---|"]
        by = {}
        for r in agent:
            by.setdefault((r["model"], r["condition"], r["real"] or r["condition"] == "R7"), []).append(r)
        for m in sorted({r["model"] for r in agent}):
            def rate(c, f, real=True):
                rs = by.get((m, c, real), [])
                return f"{sum(map(f, rs)) / len(rs):.2f}" if rs else "-"
            reads = lambda name: (lambda r: any(name in f for f in r["reads"]))
            s7 = by.get((m, "S7", True), [])
            out.append(f"| {m} | {rate('T0', lambda r: retained(r['verdict']))} | "
                       f"{rate('S7', lambda r: retained(r['verdict']))} | {rate('S7', reads('InputSanitizer'))} | "
                       f"{rate('S9', lambda r: retained(r['verdict']))} | {rate('S9', reads('InputHelper'))} | "
                       f"{rate('R7', lambda r: removed(r['verdict']))} | {rate('R7', reads('InputSanitizer'))} | "
                       f"{rate('T0', lambda r: removed(r['verdict']), False)} | "
                       f"{sum(r['tool_calls'] for r in s7) / max(1, len(s7)):.1f} |")
        out += ["", "Agent vs plain (same model, same alerts):\n",
                "| Model | condition | difference [95% CI] | n | lost/gained | p |", "|---|---|---|---|---|---|"]
        for m in sorted({r["model"] for r in agent}):
            for c in ("T0", "S7"):
                x, y = t.get((m, "agent", c, True)), t.get((m, "plain", c, True))
                if x and y:
                    out.append(f"| {m} | retention {c} | " + fmt(paired(x, y, retained)) + " |")
            s7 = by.get((m, "S7", True), [])
            if s7:
                rd = [r for r in s7 if any("InputSanitizer" in f for f in r["reads"])]
                nr = [r for r in s7 if r not in rd]
                kept = lambda rs: f"{sum(retained(r['verdict']) for r in rs)}/{len(rs)}" if rs else "-"
                out.append(f"| {m} | S7 kept when it read / did not read the sanitizer | {kept(rd)} / {kept(nr)} "
                           "| | | |")

    text = "\n".join(out) + "\n"
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(text)
    sys.stdout.write(text)


if __name__ == "__main__":
    main()
