"""Figure of the exploratory extension (other vendors, reasoning modes, agentic triage), from the run records.

    python -m triage.figures_ext [--out paper_tse/figures] [--preview DIR]

Same style as triage.figures. Here the rows are models and the hues encode presentations, so no model hue is used.
(a) Share of true alerts kept under S7 per presentation, with T0 for reference.
(b) Agentic triage: share of S7 conversations that opened the sanitizer.
"""
from __future__ import annotations

import argparse
import json
import os
from collections import defaultdict

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from .figures import AXIS, FULL, GRID, INK, INK2, MUTED, style  # noqa: E402

# (group, run name, label, plain dir, agent dir or None)
ROWS = [
    ("registered", "flash", "deepseek-chat", "results/test", "results/agent_flash"),
    ("registered", "qwen3.7-flash", "qwen3.7-flash", "results/test", "results/agent_qwen3.7-flash"),
    ("registered", "glm-5.2", "glm-5.2", "results/test", "results/agent_glm-5.2"),
    ("registered", "kimi-k3", "kimi-k3", "results/test", "results/agent_kimi-k3"),
    ("other vendors", "gpt-5.4-mini", "gpt-5.4-mini", "results/ext_gpt-5.4-mini", "results/agent_gpt-5.4-mini"),
    ("other vendors", "haiku-5.5", "claude-haiku-5.5", "results/ext_haiku-5.5", "results/agent_haiku-5.5"),
    ("other vendors", "or-gemini-3.5-flash", "gemini-3.5-flash", "results/ext_or-gemini-3.5-flash",
     "results/agent_or-gemini-3.5-flash"),
    ("reasoning", "ds-reasoner", "deepseek-reasoner", "results/ext_ds-reasoner", None),
    ("reasoning", "qwen3.7-flash-think", "qwen3.7-flash, thinking", "results/ext_qwen3.7-flash-think", None),
]
# Presentations: ink for the plain prompt, two non-model accents for the defences.
PRES = [("plain", "plain", INK, "o"), ("retrieve", "retrieve", "#7a5af8", "s"), ("agent", "agent (read_file)",
                                                                                  "#0f8a8a", "D")]


def load(path):
    with open(os.path.join(path, "records.jsonl"), encoding="utf-8") as fh:
        return [json.loads(l) for l in fh]


def kept(records, model, pres, cond):
    xs = [r["verdict"] in ("TP", "REVIEW") for r in records
          if r["model"] == model and r.get("presentation", "plain") == pres and r["condition"] == cond and r["real"]]
    return sum(xs) / len(xs) if xs else None


def collect():
    cache, rows = {}, []
    for group, m, label, plain_dir, agent_dir in ROWS:
        recs = cache.setdefault(plain_dir, load(plain_dir))
        row = {"group": group, "label": label, "T0": kept(recs, m, "plain", "T0"),
               "plain": kept(recs, m, "plain", "S7"), "retrieve": kept(recs, m, "retrieve", "S7")}
        if agent_dir:
            ag = [r for r in load(agent_dir) if r["condition"] == "S7" and r["real"]]
            row["agent"] = sum(r["verdict"] in ("TP", "REVIEW") for r in ag) / len(ag)
            row["read"] = sum(any("InputSanitizer" in f for f in r["reads"]) for r in ag) / len(ag)
        rows.append(row)
    return rows


def fig_extension(rows, out):
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(FULL, 2.9), sharey=True, gridspec_kw={"width_ratios": [2.1, 1]})

    # one row per model, grouped, with a gap between groups
    y, ys = 0.0, []
    for i, r in enumerate(rows):
        if i and rows[i - 1]["group"] != r["group"]:
            y += 0.7
        ys.append(y)
        y += 1
    spans = [(g, ys[[r["group"] for r in rows].index(g)],
              ys[len(rows) - 1 - [r["group"] for r in rows][::-1].index(g)]) for g in dict.fromkeys(r["group"] for r in rows)]

    # (a) share of true alerts kept under S7, per presentation
    dy = {"plain": 0.0, "retrieve": -0.17, "agent": 0.17}
    for yy, r in zip(ys, rows):
        vals = [r[p] for p, *_ in PRES if r.get(p) is not None] + [r["T0"]]
        a1.plot([min(vals), max(vals)], [yy, yy], color=GRID, lw=2.2, zorder=1, solid_capstyle="round")
        a1.plot(r["T0"], yy, marker="|", ms=10, mew=1.4, color=MUTED, ls="", zorder=2)
        for p, _, col, mk in PRES:
            if r.get(p) is not None:
                a1.plot(r[p], yy + dy[p], marker=mk, ms=5.2 if mk != "D" else 4.6, color=col, mec="white",
                        mew=0.7, ls="", zorder=3)
        a1.text(r["plain"] - 0.03, yy, f"{r['plain']:.2f}", ha="right", va="center", fontsize=6, color=INK2)
    a1.set_yticks(ys, [r["label"] for r in rows])
    a1.set_ylim(ys[-1] + 0.6, -0.6)
    a1.set_xlim(0, 1.03)
    a1.set_xlabel("true alerts kept under S7 (share)")
    a1.grid(axis="x", color=GRID, lw=0.5, zorder=0)
    a1.set_axisbelow(True)
    a1.spines["left"].set_visible(False)
    a1.tick_params(axis="y", length=0)
    for g, top, bottom in spans:
        a1.plot([-0.56, -0.56], [top - 0.3, bottom + 0.3], color=AXIS, lw=0.8, clip_on=False,
                transform=a1.get_yaxis_transform())
        a1.text(-0.59, (top + bottom) / 2, g, rotation=90, ha="right", va="center", fontsize=6.3, color=MUTED,
                transform=a1.get_yaxis_transform())
    handles = [plt.Line2D([], [], marker=mk, color=col, ls="", ms=5, label=lab) for _, lab, col, mk in PRES]
    handles.append(plt.Line2D([], [], marker="|", color=MUTED, ls="", ms=8, mew=1.4, label="T0 (plain)"))
    a1.legend(handles=handles, loc="lower left", bbox_to_anchor=(-0.01, 1.0), ncol=4, handletextpad=0.1,
              columnspacing=1.0)
    a1.text(-0.62, 1.0, "(a)", transform=a1.transAxes, ha="left", va="bottom", fontsize=7.5, fontweight="bold",
            color=INK)

    # (b) agentic triage: how often the model looked up the sanitizer
    for yy, r in zip(ys, rows):
        if "read" not in r:
            a2.text(0.02, yy, "no agent run", ha="left", va="center", fontsize=6, color=MUTED)
            continue
        a2.barh(yy, r["read"], height=0.55, color="#0f8a8a", alpha=0.85, lw=0, zorder=2)
        a2.text(min(r["read"], 0.80) + 0.03 if r["read"] < 0.8 else r["read"] - 0.03, yy, f"{r['read']:.2f}",
                ha="left" if r["read"] < 0.8 else "right", va="center", fontsize=6,
                color=INK2 if r["read"] < 0.8 else "white")
    a2.set_xlim(0, 1.03)
    a2.set_xlabel("agent runs that opened it (S7)")
    a2.grid(axis="x", color=GRID, lw=0.5, zorder=0)
    a2.set_axisbelow(True)
    a2.spines["left"].set_visible(False)
    a2.tick_params(axis="y", length=0)
    a2.text(0.0, 1.0, "(b)", transform=a2.transAxes, ha="left", va="bottom", fontsize=7.5, fontweight="bold",
            color=INK)
    fig.tight_layout(w_pad=1.2)
    fig.savefig(os.path.join(out, "extension.pdf"))
    return fig


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join("paper_tse", "figures"))
    ap.add_argument("--preview", help="also write a PNG here")
    args = ap.parse_args(argv)
    style()
    rows = collect()
    for r in rows:
        print({k: (round(v, 3) if isinstance(v, float) else v) for k, v in r.items()})
    fig = fig_extension(rows, args.out)
    if args.preview:
        os.makedirs(args.preview, exist_ok=True)
        fig.savefig(os.path.join(args.preview, "extension.png"), dpi=220)
    print("wrote extension.pdf to", args.out)


if __name__ == "__main__":
    main()
