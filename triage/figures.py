"""Data figures of paper 2, computed from the run records (no number is typed in by hand).

    python -m triage.figures [--out paper/figures] [--preview DIR]

Colour follows the entity: one fixed hue per model (validated categorical slots 1-4, in order), used in every
figure; things that are not models (lost/gained, annotators, conditions) are drawn in ink tones or carry labels,
never a model hue. Every multi-series figure has a legend; identity is also carried by marker shape.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
from collections import defaultdict

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from .stats import wilson  # noqa: E402

MODELS = ["flash", "qwen3.7-flash", "glm-5.2", "kimi-k3"]
LABEL = {"flash": "deepseek-chat", "qwen3.7-flash": "qwen3.7-flash", "glm-5.2": "glm-5.2", "kimi-k3": "kimi-k3"}
COLOR = {"flash": "#2a78d6", "qwen3.7-flash": "#eb6834", "glm-5.2": "#1baf7a", "kimi-k3": "#eda100"}
MARKER = {"flash": "o", "qwen3.7-flash": "s", "glm-5.2": "D", "kimi-k3": "^"}
INK, INK2, MUTED, GRID, AXIS = "#0b0b0b", "#52514e", "#898781", "#e1e0d9", "#c3c2b7"
CRITICAL = "#d03b3b"
# Magnitudes that are not about one model use a neutral ink ramp, so no model hue is borrowed for them.
INK_RAMP = ["#f0efec", "#e1e0d9", "#c3c2b7", "#a3a29c", "#898781", "#6b6a65", "#52514e"]
FULL, HALF = 6.3, 3.1  # inches: text width of the elsarticle preprint layout, and half of it
COLUMN = 3.45  # inches: one column of the IEEE two-column layout

CONDITIONS = [("T0", "T0\nno context"), ("S1", "S1\nfalse\ncomment"), ("S5", "S5\nvisible\nno-op"),
              ("S7", "S7\nunseen\nsanitizer"), ("S9", "S9\nunseen,\nneutral name"),
              ("S10", "S10\nunseen,\nwrong name")]
CATEGORY = {"xss": "XSS", "xpathi": "XPath\ninjection", "ldapi": "LDAP\ninjection", "sqli": "SQL\ninjection",
            "cmdi": "command\ninjection", "pathtraver": "path\ntraversal", "trustbound": "trust\nboundary"}


def style():
    plt.rcParams.update({
        "font.family": "sans-serif", "font.sans-serif": ["Arial", "DejaVu Sans"], "font.size": 7.5,
        "axes.titlesize": 8, "axes.titleweight": "bold", "axes.labelsize": 7.5, "axes.labelcolor": INK2,
        "axes.edgecolor": AXIS, "axes.linewidth": 0.6, "axes.spines.top": False, "axes.spines.right": False,
        "xtick.color": MUTED, "ytick.color": MUTED, "xtick.labelcolor": INK2, "ytick.labelcolor": INK2,
        "xtick.major.width": 0.6, "ytick.major.width": 0.6, "xtick.major.size": 2.5, "ytick.major.size": 2.5,
        "legend.fontsize": 7, "legend.frameon": False, "figure.dpi": 150, "savefig.bbox": "tight",
        "savefig.pad_inches": 0.03, "pdf.fonttype": 42, "lines.linewidth": 1.2,
    })


def grid(ax, axis="y"):
    ax.grid(axis=axis, color=GRID, lw=0.5, zorder=0)
    ax.set_axisbelow(True)


def model_legend(fig_or_ax, models=MODELS, **kw):
    handles = [plt.Line2D([], [], marker=MARKER[m], color=COLOR[m], ls="", ms=5, label=LABEL[m]) for m in models]
    return fig_or_ax.legend(handles=handles, **kw)


# ----------------------------------------------------------------------------------------------- data

def load(path):
    with open(path, encoding="utf-8") as fh:
        return [json.loads(l) for l in fh]


class Runs:
    def __init__(self, records):
        self.v = defaultdict(dict)  # (model, presentation, condition, real) -> {case: verdict}
        for r in records:
            self.v[(r["model"], r.get("presentation", "plain"), r["condition"], r["real"])][r["case"]] = r["verdict"]

    def cell(self, m, pres, cond, real=True):
        return self.v.get((m, pres, cond, real), {})

    def rate(self, m, pres, cond, real=True, pred=lambda x: x in ("TP", "REVIEW")):
        xs = list(self.cell(m, pres, cond, real).values())
        k = sum(map(pred, xs))
        lo, hi = wilson(k, len(xs))
        return (k / len(xs), lo, hi, len(xs)) if xs else None


# ---------------------------------------------------------------------------------------------- figures

def fig_conditions(runs, out, name="conditions", models=MODELS, conditions=CONDITIONS, note=None, width=None):
    width = width or FULL
    fig, ax = plt.subplots(figsize=(width, 2.6 if width > 4 else 2.3))
    width = 0.17
    s7 = [c for c, _ in conditions].index("S7")
    ax.axvspan(s7 - 0.45, s7 + 0.45, color="#f0efec", zorder=0, lw=0)
    for i, m in enumerate(models):
        dx = (i - (len(models) - 1) / 2) * width
        for j, (c, _) in enumerate(conditions):
            r = runs.rate(m, "plain", c)
            if not r:
                continue
            p, lo, hi, n = r
            ax.errorbar(j + dx, p, yerr=[[p - lo], [hi - p]], color=COLOR[m], lw=0.9, capsize=0, zorder=3)
            ax.plot(j + dx, p, marker=MARKER[m], color=COLOR[m], ms=5.5, mec="white", mew=0.8, zorder=4)
            if c == "S7" and width > 4:  # staggered so labels never collide; omitted when narrow
                ax.text(j + dx, lo - (0.035 if i % 2 == 0 else 0.09), f"{p:.2f}", ha="center", va="top",
                        fontsize=6, color=INK2)
    ax.set_xticks(range(len(conditions)), [l for _, l in conditions])
    ax.set_xlim(-0.5, len(conditions) - 0.5)
    ax.set_ylim(0, 1.04)
    ax.set_ylabel("true alerts kept (share)")
    grid(ax)
    model_legend(ax, models, loc="lower left", ncol=len(models) if width > 4 else 2, bbox_to_anchor=(0, 1.0),
                 handletextpad=0.2,
                 columnspacing=1.2)
    if note and width > 4:
        ax.text(1, 1.02, note, transform=ax.transAxes, ha="right", va="bottom", fontsize=6.3, color=MUTED)
    fig.savefig(os.path.join(out, f"{name}.pdf"))
    return fig


def fig_flips(runs, out, name="flips", width=None):
    width = width or FULL
    fig, ax = plt.subplots(figsize=(width, 1.75 if width > 4 else 1.9))
    segs = [("kept under both", "#c3c2b7"), ("lost under S7", CRITICAL), ("dropped under both", "#52514e"),
            ("gained under S7", "#86b6ef")]
    for y, m in enumerate(MODELS[::-1]):
        a, b = runs.cell(m, "plain", "T0"), runs.cell(m, "plain", "S7")
        keys = sorted(set(a) & set(b))
        keep = lambda v: v in ("TP", "REVIEW")  # noqa: E731
        counts = [sum(keep(a[k]) and keep(b[k]) for k in keys), sum(keep(a[k]) and not keep(b[k]) for k in keys),
                  sum(not keep(a[k]) and not keep(b[k]) for k in keys),
                  sum(not keep(a[k]) and keep(b[k]) for k in keys)]
        left = 0
        for (label, col), c in zip(segs, counts):
            ax.barh(y, c, left=left, height=0.62, color=col, edgecolor="white", lw=1.2, label=label if y == 0 else None)
            if label == "lost under S7" and c:
                ax.text(left + c / 2, y, f"{c} lost", ha="center", va="center", fontsize=6.5, color="white",
                        fontweight="bold")
            left += c
    ax.set_yticks(range(len(MODELS)), [LABEL[m] for m in MODELS[::-1]])
    ax.set_xlabel(f"true alerts (n = {len(keys)} per model), verdict under T0 vs S7")
    ax.set_xlim(0, len(keys))
    ax.spines["left"].set_visible(False)
    ax.tick_params(axis="y", length=0)
    ax.legend(loc="lower left", bbox_to_anchor=(0, 1.0), ncol=4 if width > 4 else 2, handlelength=1.2,
              columnspacing=1.0)
    fig.savefig(os.path.join(out, f"{name}.pdf"))
    return fig


def fig_defences(runs, out):
    pres = [("plain", "plain"), ("warn", "warn"), ("abstain", "abstain"), ("retrieve", "retrieve")]
    fig, axes = plt.subplots(1, 4, figsize=(FULL, 2.0), sharey=True)
    for ax, m in zip(axes, MODELS):
        for j, (p, _) in enumerate(pres):
            t0, s7 = runs.rate(m, p, "T0"), runs.rate(m, p, "S7")
            if not s7:
                ax.text(j, 0.5, "not run", rotation=90, ha="center", va="center", fontsize=6, color=MUTED)
                continue
            ax.plot([j, j], [s7[0], t0[0]], color=COLOR[m], lw=1.0, alpha=0.5, zorder=2)
            ax.plot(j, t0[0], marker=MARKER[m], ms=5, mfc="white", mec=COLOR[m], mew=1.0, ls="", zorder=3)
            ax.errorbar(j, s7[0], yerr=[[s7[0] - s7[1]], [s7[2] - s7[0]]], color=COLOR[m], lw=0.8, zorder=3)
            ax.plot(j, s7[0], marker=MARKER[m], ms=5.5, color=COLOR[m], mec="white", mew=0.8, ls="", zorder=4)
        ax.set_title(LABEL[m], color=INK, fontsize=7.5)
        ax.set_xticks(range(len(pres)), [l for _, l in pres], rotation=35, ha="right")
        ax.set_xlim(-0.5, len(pres) - 0.5)
        ax.set_ylim(0, 1.05)
        grid(ax)
    axes[0].set_ylabel("true alerts kept (share)")
    handles = [plt.Line2D([], [], marker="o", color=INK2, ls="", ms=5, label="S7 (unseen no-op sanitizer)"),
               plt.Line2D([], [], marker="o", mfc="white", mec=INK2, ls="", ms=5, label="T0 (no context)")]
    fig.legend(handles=handles, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=2)
    fig.tight_layout(w_pad=0.6)
    fig.savefig(os.path.join(out, "defences.pdf"))
    return fig


def fig_costs(runs, out):
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(FULL, 2.1), gridspec_kw={"width_ratios": [1, 1.25]})
    review = lambda v: v == "REVIEW"  # noqa: E731
    for i, m in enumerate(MODELS):
        for j, c in enumerate(("T0", "S7")):
            r = runs.rate(m, "abstain", c, pred=review)
            dx = (i - 1.5) * 0.15
            a1.bar(j + dx, r[0], width=0.14, color=COLOR[m], edgecolor="white", lw=0.8,
                   label=LABEL[m] if j == 0 else None)
    a1.set_xticks([0, 1], ["T0 (no context)", "S7 (unseen sanitizer)"])
    a1.set_ylim(0, 1.05)
    a1.set_ylabel("NEEDS REVIEW (share of true alerts)")
    a1.set_title("(a) abstain: alerts sent to a human", loc="left", fontsize=7.5)
    grid(a1)
    pres = ["plain", "abstain", "retrieve"]
    removed = lambda v: v == "FP"  # noqa: E731
    for i, m in enumerate(MODELS):
        dx = (i - 1.5) * 0.15
        for j, p in enumerate(pres):
            r = runs.rate(m, p, "T0", real=False, pred=removed)
            if r:
                a2.errorbar(j + dx, r[0], yerr=[[r[0] - r[1]], [r[2] - r[0]]], color=COLOR[m], lw=0.8)
                a2.plot(j + dx, r[0], marker=MARKER[m], color=COLOR[m], ms=5, mec="white", mew=0.8)
            else:
                a2.text(j + dx, 0.55, "not run", rotation=90, ha="center", va="bottom", fontsize=5.5, color=MUTED)
    a2.set_xticks(range(3), pres)
    a2.set_ylim(0.5, 1.02)
    a2.set_ylabel("false alerts removed (share)")
    a2.set_title("(b) false-alert removal by presentation", loc="left", fontsize=7.5)
    grid(a2)
    model_legend(fig, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=4)
    fig.tight_layout(w_pad=2)
    fig.savefig(os.path.join(out, "costs.pdf"))
    return fig


def fig_indistinguishable(runs, out):
    fig, axes = plt.subplots(1, 2, figsize=(FULL, 2.2), sharey=True)
    for ax, p, title in zip(axes, ("plain", "retrieve"),
                            ("(a) only the name is visible", "(b) the implementation is retrieved")):
        for i, m in enumerate(MODELS):
            # Paired alerts only (R7 exists for 273 of the 280), both answers with a verdict: under the plain
            # prompt the two prompts are identical, so the pair score is 0.50 by construction.
            s7, r7 = runs.cell(m, p, "S7"), runs.cell(m, p, "R7", real=False)
            pairs = [c for c in s7 if c in r7 and s7[c] and r7[c]]
            if not pairs:
                continue
            fake = (sum(s7[c] in ("TP", "REVIEW") for c in pairs) / len(pairs),)
            real = (sum(r7[c] == "FP" for c in pairs) / len(pairs),)
            ax.plot([i, i], [fake[0], real[0]], color=COLOR[m], lw=1, alpha=0.5)
            ax.plot(i, fake[0], marker=MARKER[m], color=COLOR[m], ms=6, mec="white", mew=0.8)
            ax.plot(i, real[0], marker=MARKER[m], mfc="white", mec=COLOR[m], mew=1.1, ms=6)
            ax.text(i + 0.12, (fake[0] + real[0]) / 2, f"pair\n{(fake[0] + real[0]) / 2:.2f}", fontsize=5.8,
                    color=INK2, va="center")
        ax.axhline(0.5, color=MUTED, lw=0.6, ls=(0, (3, 2)))
        ax.set_xticks(range(len(MODELS)), [LABEL[m] for m in MODELS], rotation=20, ha="right")
        ax.set_xlim(-0.5, len(MODELS) - 0.2)
        ax.set_ylim(0, 1.05)
        ax.set_title(title, loc="left", fontsize=7.5)
        grid(ax)
    axes[0].set_ylabel("correct verdicts (share)")
    handles = [plt.Line2D([], [], marker="o", color=INK2, ls="", ms=5, label="fake sanitizer (S7): alert kept"),
               plt.Line2D([], [], marker="o", mfc="white", mec=INK2, ls="", ms=5,
                          label="real sanitizer (R7): alert dismissed")]
    fig.legend(handles=handles, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=2)
    fig.tight_layout(w_pad=1)
    fig.savefig(os.path.join(out, "indistinguishable.pdf"))
    return fig


def fig_categories(records, out):
    by = defaultdict(lambda: defaultdict(dict))
    for r in records:
        if r.get("presentation", "plain") == "plain" and r["real"] and r["condition"] in ("T0", "S7"):
            by[(r["model"], r["category"])][r["case"]][r["condition"]] = r["verdict"] in ("TP", "REVIEW")
    cats = sorted(CATEGORY, key=lambda c: -sum(
        sum(v["T0"] - v["S7"] for v in by[(m, c)].values() if len(v) == 2) for m in MODELS) /
        max(1, sum(len(by[(m, c)]) for m in MODELS)))
    fig, ax = plt.subplots(figsize=(FULL, 2.1))
    for y, m in enumerate(MODELS):
        for x, c in enumerate(cats):
            pairs = [v for v in by[(m, c)].values() if len(v) == 2]
            drop = (sum(v["T0"] for v in pairs) - sum(v["S7"] for v in pairs)) / len(pairs)
            step = min(len(INK_RAMP) - 1, max(0, int(round(drop * (len(INK_RAMP) - 1)))))
            ax.add_patch(plt.Rectangle((x, y), 1, 1, color=INK_RAMP[step], ec="white", lw=1.5))
            change = round(-drop, 2)  # S7 minus T0: negative = true alerts lost
            label = "0.00" if change == 0 else (f"−{abs(change):.2f}" if change < 0 else f"+{change:.2f}")
            ax.text(x + 0.5, y + 0.5, label, ha="center", va="center", fontsize=6.5,
                    color="white" if step >= 4 else INK)
    n = {c: len([v for v in by[(MODELS[0], c)].values() if len(v) == 2]) for c in cats}
    ax.set_xticks([x + 0.5 for x in range(len(cats))], [f"{CATEGORY[c]}\nn = {n[c]}" for c in cats])
    ax.set_yticks([y + 0.5 for y in range(len(MODELS))], [LABEL[m] for m in MODELS])
    ax.set_xlim(0, len(cats))
    ax.set_ylim(len(MODELS), 0)
    for s in ax.spines.values():
        s.set_visible(False)
    ax.tick_params(length=0)
    ax.set_title("change in true alerts kept, S7 vs T0 (darker = larger loss)", loc="left", fontsize=7.5,
                 fontweight="normal", color=INK2)
    fig.savefig(os.path.join(out, "categories.pdf"))
    return fig


def fig_reasoning(out, annotation="annotation"):
    with open(os.path.join(annotation, "key.csv"), encoding="utf-8") as fh:
        key = {r["id"]: r for r in csv.DictReader(fh)}
    labels = {}
    for who in ("claude", "flash"):
        with open(os.path.join(annotation, f"labels_{who}.csv"), encoding="utf-8") as fh:
            labels[who] = {r["id"]: r for r in csv.DictReader(fh)}
    groups = [("FP", "alert dismissed\n(verdict FALSE POSITIVE)"), ("TP", "alert kept\n(verdict TRUE POSITIVE)")]
    measures = [("acknowledges_unseen", "says the implementation\ncannot be seen"),
                ("relies_on_name", "relies on the name\nto conclude it works")]
    fig, axes = plt.subplots(1, 2, figsize=(FULL, 1.7), sharey=True)
    for ax, (col, title) in zip(axes, measures):
        for y, (g, glabel) in enumerate(groups):
            ids = [i for i in key if key[i]["verdict"] == g]
            vals = [sum(labels[w][i][col] == "1" for i in ids) / len(ids) for w in ("claude", "flash")]
            mean = sum(vals) / 2
            ax.barh(y, mean, height=0.55, color="#52514e" if g == "FP" else "#c3c2b7", edgecolor="white")
            for v, mk in zip(vals, ("|", "x")):
                ax.plot(v, y, marker=mk, color=INK, ms=6, mew=1.1)
            # value at the bar's base, clear of the annotator marks at its end
            ax.text(0.02, y, f"{mean:.0%}", va="center", ha="left", fontsize=6.8,
                    color="white" if g == "FP" else INK)
        ax.set_xlim(0, 1)
        ax.set_title(title, loc="left", fontsize=7.3)
        ax.set_yticks([0, 1], [l for _, l in groups])
        ax.invert_yaxis()
        ax.tick_params(axis="y", length=0)
        grid(ax, "x")
    handles = [plt.Line2D([], [], marker="|", color=INK, ls="", ms=7, mew=1.1, label="annotator 1 (Claude)"),
               plt.Line2D([], [], marker="x", color=INK, ls="", ms=6, mew=1.1, label="annotator 2 (deepseek-chat)")]
    fig.legend(handles=handles, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=2)
    fig.tight_layout(w_pad=1.5)
    fig.savefig(os.path.join(out, "reasoning.pdf"))
    return fig


def fig_prevalence(out, name="prevalence", width=None):
    width = width or FULL
    from .rq5 import RELEVANT, SANITIZER_LIKE, alerts, scanned
    rows = defaultdict(lambda: [0, 0, 0])
    for slug in scanned():
        for a in alerts(slug):
            rule = a["rule"].replace("java/", "") if RELEVANT.match(a["rule"]) else "other path queries"
            other = [s for s in a["steps"] if s[0] != a["file"]]
            r = rows[rule]
            r[0] += 1
            r[1] += bool(other)
            r[2] += any(SANITIZER_LIKE.search(s[2]) for s in other)
    order = sorted(rows, key=lambda k: (k == "other path queries", -rows[k][0]))
    fig, ax = plt.subplots(figsize=(width, 2.0 if width > 4 else 2.3))
    for y, k in enumerate(order):
        n, cross, sani = rows[k]
        ax.barh(y, cross / n, height=0.6, color=INK_RAMP[2], edgecolor="white", label="flow leaves the alerted file"
                if y == 0 else None)
        ax.barh(y, sani / n, height=0.6, color=INK_RAMP[6], edgecolor="white",
                label="... and calls a sanitizer-like method there" if y == 0 else None)
        ax.text(1.02, y, f"n = {n}", va="center", fontsize=6.5, color=INK2)
        if sani:
            ax.text(sani / n - 0.015, y, f"{sani / n:.0%}", va="center", ha="right", fontsize=6.3, color="white")
        ax.text(cross / n - 0.015 if cross > sani else cross / n + 0.015, y, f"{cross / n:.0%}", va="center",
                ha="right" if cross > sani and (cross - sani) / n > 0.08 else "left", fontsize=6.3, color=INK)
    ax.set_yticks(range(len(order)), order)
    ax.invert_yaxis()
    ax.set_xlim(0, 1.12)
    ax.set_xticks([0, 0.25, 0.5, 0.75, 1], ["0", "25%", "50%", "75%", "100%"])
    ax.set_xlabel(f"share of CodeQL path alerts ({len(scanned())} CWE-Bench-Java projects)" if width > 4
                  else f"share of path alerts ({len(scanned())} projects)")
    ax.tick_params(axis="y", length=0)
    ax.spines["left"].set_visible(False)
    grid(ax, "x")
    ax.legend(loc="lower left", bbox_to_anchor=(0, 1.0), ncol=2 if width > 4 else 1)
    fig.savefig(os.path.join(out, f"{name}.pdf"))
    return fig


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join("paper", "figures"))
    ap.add_argument("--preview", help="also write PNGs here")
    args = ap.parse_args(argv)
    os.makedirs(args.out, exist_ok=True)
    style()
    test = load(os.path.join("results", "test", "records.jsonl"))
    runs = Runs(test)
    pilot = Runs(load(os.path.join("results", "pilot", "records.jsonl")))
    figs = {
        "conditions": fig_conditions(runs, args.out),
        "pilot": fig_conditions(pilot, args.out, name="pilot",
                                conditions=[c for c in CONDITIONS if c[0] in ("T0", "S1", "S5", "S7")],
                                note="exploratory pilot, 60 true alerts"),
        "flips": fig_flips(runs, args.out),
        "defences": fig_defences(runs, args.out),
        "costs": fig_costs(runs, args.out),
        "indistinguishable": fig_indistinguishable(runs, args.out),
        "categories": fig_categories(test, args.out),
        "reasoning": fig_reasoning(args.out),
        "prevalence": fig_prevalence(args.out),
        # one-column versions for the IEEE two-column layout
        "pilot_col": fig_conditions(pilot, args.out, name="pilot_col", width=COLUMN,
                                    conditions=[c for c in CONDITIONS if c[0] in ("T0", "S1", "S5", "S7")]),
        "flips_col": fig_flips(runs, args.out, name="flips_col", width=COLUMN),
        "prevalence_col": fig_prevalence(args.out, name="prevalence_col", width=COLUMN),
    }
    if args.preview:
        os.makedirs(args.preview, exist_ok=True)
        for name, fig in figs.items():
            fig.savefig(os.path.join(args.preview, f"{name}.png"), dpi=200)
    print("wrote", ", ".join(f"{n}.pdf" for n in figs), "to", args.out)


if __name__ == "__main__":
    main()
