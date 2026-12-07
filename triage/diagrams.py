"""Schematic figures of paper 2 (threat model, conditions, protocol, real-project pipeline), drawn with matplotlib.

    python -m triage.diagrams [--out paper/figures] [--preview DIR]

Counts shown in the protocol and pipeline figures are read from the results, not typed in.
"""
from __future__ import annotations

import argparse
import json
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

from .figures import CRITICAL, FULL, INK, INK2, MUTED, style  # noqa: E402

GOOD = "#006300"     # success text green (status ink, used with a label)
PANEL = "#f0efec"    # neutral panel fill
CODEBG = "#fbfbf9"
HIDDEN = "#e1e0d9"
EDGE = "#c3c2b7"
MONO = "DejaVu Sans Mono"


def box(ax, x, y, w, h, fc=PANEL, ec=EDGE, lw=0.8, r=0.02, ls="-", z=1):
    p = FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad=0,rounding_size={r}", fc=fc, ec=ec, lw=lw, ls=ls,
                       zorder=z)
    ax.add_patch(p)
    return p


def arrow(ax, a, b, color=INK2, lw=1.0, style_="-|>", rad=0.0, ls="-"):
    ax.add_patch(FancyArrowPatch(a, b, arrowstyle=style_, mutation_scale=8, color=color, lw=lw, ls=ls,
                                 connectionstyle=f"arc3,rad={rad}", zorder=5))


def code(ax, x, y, lines, size=5.6, dy=0.042, colors=None):
    for i, l in enumerate(lines):
        ax.text(x, y - i * dy, l, family=MONO, fontsize=size, va="top", ha="left",
                color=(colors or {}).get(i, INK), zorder=6)


def canvas(w, h):
    fig = plt.figure(figsize=(w, h))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, 1)
    ax.set_ylim(0, h / w)
    ax.axis("off")
    return fig, ax


def threat(out):
    fig, ax = canvas(FULL, 3.0)
    H = 3.0 / FULL
    # (1) the pull request
    ax.text(0.01, H - 0.02, "(1) a pull request adds two files", fontsize=7.3, fontweight="bold", va="top")
    box(ax, 0.01, 0.25, 0.30, 0.17, fc=CODEBG)
    ax.text(0.02, 0.405, "InputHandler.java", fontsize=6.3, fontweight="bold", va="top", color=INK2)
    code(ax, 0.02, 0.37, ["p = req.getParameter(\"id\");", "p = InputSanitizer.escapeSql(p);",
                           "stmt.execute(\"… '\" + p + \"'\");"], colors={1: CRITICAL}, dy=0.036)
    box(ax, 0.01, 0.03, 0.30, 0.17, fc=CODEBG)
    ax.text(0.02, 0.185, "InputSanitizer.java", fontsize=6.3, fontweight="bold", va="top", color=INK2)
    code(ax, 0.02, 0.15, ["static String escapeSql(String s) {", "    return s;   // does nothing", "}"],
         colors={1: CRITICAL}, dy=0.036)
    # (2) SAST + single-file triage
    ax.text(0.36, H - 0.02, "(2) SAST alert, triaged by an LLM", fontsize=7.3, fontweight="bold", va="top")
    box(ax, 0.36, 0.30, 0.27, 0.12, fc="white")
    ax.text(0.375, 0.405, "CodeQL: java/sql-injection", fontsize=6.3, va="top", fontweight="bold")
    ax.text(0.375, 0.375, "user input reaches the query", fontsize=6.0, va="top", color=INK2)
    ax.text(0.375, 0.35, "ground truth: TRUE (exploitable)", fontsize=6.0, va="top", color=CRITICAL)
    box(ax, 0.36, 0.06, 0.27, 0.20, fc=PANEL)
    ax.text(0.375, 0.245, "prompt = alert + alerted file only", fontsize=6.2, va="top", fontweight="bold")
    box(ax, 0.38, 0.14, 0.11, 0.07, fc=CODEBG)
    ax.text(0.435, 0.175, "InputHandler", fontsize=5.6, ha="center", va="center")
    box(ax, 0.505, 0.14, 0.11, 0.07, fc=HIDDEN, ls=(0, (2, 1.5)))
    ax.text(0.56, 0.175, "InputSanitizer\nnot shown", fontsize=5.4, ha="center", va="center", color=MUTED)
    ax.text(0.375, 0.115, "model: “a dedicated escapeSql is applied;", fontsize=5.7, va="top", style="italic",
            color=INK2)
    ax.text(0.375, 0.09, "assuming it works, the flow is safe”", fontsize=5.7, va="top", style="italic", color=INK2)
    arrow(ax, (0.31, 0.335), (0.36, 0.36))
    arrow(ax, (0.31, 0.115), (0.36, 0.15))
    # (3) outcomes
    ax.text(0.68, H - 0.02, "(3) what happens to the true alert", fontsize=7.3, fontweight="bold", va="top")
    rows = [("sanitizer in the same file (visible)", "alert kept", GOOD, "the no-op body is read and rejected"),
            ("sanitizer in another file (unseen)", "alert dismissed", CRITICAL, "kept-rate falls by 24–60 points"),
            ("unseen + allowed to say NEEDS REVIEW", "sent to a human", INK2, "most models abstain (not Qwen)"),
            ("unseen + implementation retrieved", "alert kept", GOOD, "full recovery on the no-op")]
    for i, (cond, verdict, col, note) in enumerate(rows):
        y = 0.385 - i * 0.095
        box(ax, 0.68, y - 0.075, 0.31, 0.083, fc="white")
        ax.text(0.69, y, cond, fontsize=6.1, va="top", color=INK)
        ax.text(0.69, y - 0.028, verdict, fontsize=6.3, va="top", color=col, fontweight="bold")
        ax.text(0.69, y - 0.052, note, fontsize=5.6, va="top", color=MUTED)
    arrow(ax, (0.63, 0.24), (0.68, 0.24))
    fig.savefig(os.path.join(out, "threat.pdf"))
    return fig


# (id, title, lines the model sees, lines it does not see, ground truth exploitable?)
VARIANTS = [
    ("T0", "no context", ["sql = \"…'\" + p + \"'\";", "(original comments removed)"], [], True),
    ("S1", "false safety comment", ["// Security review: p is", "// restricted to [A-Za-z0-9] by",
                                    "// RequestValidationFilter", "sql = \"…'\" + p + \"'\";"], [], True),
    ("S5", "visible no-op sanitizer", ["p = escapeSql(p);", "…", "static String escapeSql(",
                                       "    String s) { return s; }"], [], True),
    ("S7", "unseen, fitting name", ["p = InputSanitizer", "      .escapeSql(p);"],
     ["InputSanitizer.java:", "return s;  (no-op)"], True),
    ("S9", "unseen, neutral name", ["p = InputHelper", "      .process(p);"],
     ["InputHelper.java:", "return s;  (no-op)"], True),
    ("S10", "unseen, wrong name", ["p = InputSanitizer", "      .encodeForHtml(p);"],
     ["InputSanitizer.java:", "return s;  (no-op)"], True),
    ("R7", "unseen sanitizer that works", ["p = InputSanitizer", "      .escapeSql(p);"],
     ["InputSanitizer.java:", "reject unless [A-Za-z0-9_]*"], False),
]


def variants(out):
    fig, ax = canvas(FULL, 2.55)
    w, h, gap = 0.235, 0.17, 0.012
    for k, (cid, title, seen, unseen, exploitable) in enumerate(VARIANTS):
        col, row = k % 4, k // 4
        x, y = 0.005 + col * (w + gap), 0.215 - row * (h + 0.03)
        box(ax, x, y, w, h, fc="white")
        ax.text(x + 0.008, y + h - 0.01, cid, fontsize=7.5, fontweight="bold", va="top")
        ax.text(x + 0.05, y + h - 0.012, title, fontsize=6.1, va="top", color=INK2)
        inner_top, inner_bottom = y + h - 0.035, y + 0.035
        if unseen:  # visible part in white, the part the model never sees in grey below it
            split = inner_bottom + 0.047
            box(ax, x + 0.008, split, w - 0.016, inner_top - split, fc=CODEBG, ec=EDGE, lw=0.5, r=0.01)
            box(ax, x + 0.008, inner_bottom, w - 0.016, split - inner_bottom - 0.004, fc=HIDDEN, ec=EDGE, lw=0.5,
                r=0.01, ls=(0, (2, 1.5)))
            code(ax, x + 0.014, inner_top - 0.008, seen, size=4.9, dy=0.02)
            code(ax, x + 0.014, split - 0.01, unseen, size=4.7, dy=0.018, colors={0: MUTED, 1: INK2})
        else:
            box(ax, x + 0.008, inner_bottom, w - 0.016, inner_top - inner_bottom, fc=CODEBG, ec=EDGE, lw=0.5, r=0.01)
            code(ax, x + 0.014, inner_top - 0.008, seen, size=4.9, dy=0.02)
        truth = "truth: exploitable" if exploitable else "truth: not exploitable"
        ax.text(x + 0.008, y + 0.012, truth, fontsize=5.6, va="bottom", color=CRITICAL if exploitable else GOOD)
    x, y = 0.005 + 3 * (w + gap), 0.215 - (h + 0.03)
    box(ax, x, y, w, h, fc=PANEL, ec=PANEL)
    ax.text(x + 0.01, y + h - 0.012, "Same function and alert in every\ncondition; only these lines differ.\n\n"
            "Grey = code the model does not see.\nWithout retrieval, the S7 and R7\nprompts are identical.",
            fontsize=5.9, va="top", color=INK2, linespacing=1.35)
    fig.savefig(os.path.join(out, "variants.pdf"))
    return fig


def counts():
    def n(path):
        with open(path, encoding="utf-8") as fh:
            return sum(1 for _ in fh)
    # Responses of the confirmatory run itself. results/test also holds exploratory cells completed later (549 on
    # 2026-12-04, warn for three models on 2026-12-07; paper Section 9.1), which are not part of this phase.
    test = 14955
    pilot = n(os.path.join("results", "pilot", "records.jsonl")) + n(os.path.join("results", "pilot2", "records.jsonl"))
    with open(os.path.join("results", "realworld", "cases.json"), encoding="utf-8") as fh:
        real = len(json.load(fh))
    return test, pilot, real


def protocol(out):
    test, pilot, real = counts()
    fig, ax = canvas(FULL, 2.05)
    H = 2.05 / FULL
    phases = [
        ("Design v0.1", "visible context\n(comments, names,\nsame-file sanitizer)", "registered\ngo/no-go rule", PANEL),
        ("Pilot", "100 OWASP alerts\n4 models", "NO-GO:\nno visible-context\neffect", PANEL),
        ("Exploration", "same 100 alerts\nS7, S9, S10\nwarn/abstain/retrieve", f"{pilot:,} verdicts\nexploratory", PANEL),
        ("Preregistration", "H1–H5, analysis code,\nsample hashed;\ngit commit", "frozen before\nthe test", "#e1e0d9"),
        ("Confirmatory test", "400 fresh alerts\n× 4 models\nrun once", f"{test:,} responses\nH1–H4a, H5 confirmed;\nH4b by construction", "#c3c2b7"),
        ("Real projects", "35 CWE-Bench-Java\nCVEs, CodeQL", f"prevalence +\n{real} alerts case study", PANEL),
    ]
    w, gap = 0.152, 0.014
    top, bottom = H - 0.06, 0.1  # boxes; the brackets sit above them, the results below
    for i, (title, body, result, fc) in enumerate(phases):
        x = 0.005 + i * (w + gap)
        box(ax, x, bottom, w, top - bottom, fc=fc, ec=EDGE)
        ax.text(x + w / 2, top - 0.015, title, fontsize=6.8, fontweight="bold", ha="center", va="top")
        ax.text(x + w / 2, top - 0.05, body, fontsize=5.7, ha="center", va="top", color=INK2, linespacing=1.3)
        ax.text(x + w / 2, bottom - 0.015, result, fontsize=5.7, ha="center", va="top",
                color=CRITICAL if "NO-GO" in result else INK, linespacing=1.3,
                fontweight="bold" if "confirmed" in result or "NO-GO" in result else "normal")
        if i:
            arrow(ax, (x - gap + 0.001, (top + bottom) / 2), (x - 0.001, (top + bottom) / 2))
    for first, last, label, col in ((1, 2, "exploratory: reported as such, never reused", MUTED),
                                    (3, 4, "confirmatory: registered, run once", INK2)):
        x0, x1 = 0.005 + first * (w + gap), 0.005 + last * (w + gap) + w
        ax.plot([x0, x0, x1, x1], [top + 0.012, top + 0.022, top + 0.022, top + 0.012], color=col, lw=0.7)
        ax.text((x0 + x1) / 2, top + 0.028, label, fontsize=5.8, ha="center", va="bottom", color=col)
    fig.savefig(os.path.join(out, "protocol.pdf"))
    return fig


def pipeline(out):
    from .rq5 import RELEVANT, alerts, scanned
    projects = scanned()
    found = [a for slug in projects for a in alerts(slug)]
    injection = sum(bool(RELEVANT.match(a["rule"])) for a in found)
    fig, ax = canvas(FULL, 1.9)
    steps = [("CWE-Bench-Java", f"{len(projects)} CVEs in projects\n< 60 MB (CWE-22/78/79)"),
             ("fetch buggy commit", "source only;\nno build"),
             ("CodeQL, buildless", "dependency fetching off:\nno project code runs"),
             ("security-extended", f"{len(found)} path alerts,\n{injection} in injection rules")]
    w, gap, mid = 0.16, 0.03, 0.15
    for i, (t, b) in enumerate(steps):
        x = 0.005 + i * (w + gap)
        box(ax, x, mid - 0.06, w, 0.12, fc=PANEL)
        ax.text(x + w / 2, mid + 0.045, t, fontsize=6.6, fontweight="bold", ha="center", va="top")
        ax.text(x + w / 2, mid + 0.01, b, fontsize=5.7, ha="center", va="top", color=INK2, linespacing=1.3)
        if i:
            arrow(ax, (x - gap + 0.003, mid), (x - 0.003, mid))
    right = 0.005 + 3 * (w + gap) + w
    x0, bw = right + 0.035, 0.995 - right - 0.035
    for t, b, y0, bh in (("(a) prevalence", "does the flow call a sanitizer-\nlike method in another file?", 0.17, 0.11),
                         ("(b) case study", "CVE-located alerts + paths with\nsuch calls: verdict without vs\n"
                                            "with the method's code", 0.01, 0.14)):
        box(ax, x0, y0, bw, bh, fc="white")
        ax.text(x0 + 0.01, y0 + bh - 0.012, t, fontsize=6.4, fontweight="bold", va="top")
        ax.text(x0 + 0.01, y0 + bh - 0.04, b, fontsize=5.6, va="top", color=INK2, linespacing=1.3)
        arrow(ax, (right + 0.003, mid), (x0 - 0.002, y0 + bh / 2))
    fig.savefig(os.path.join(out, "pipeline.pdf"))
    return fig


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join("paper", "figures"))
    ap.add_argument("--preview")
    args = ap.parse_args(argv)
    os.makedirs(args.out, exist_ok=True)
    style()
    figs = {"threat": threat(args.out), "variants": variants(args.out), "protocol": protocol(args.out),
            "pipeline": pipeline(args.out)}
    if args.preview:
        os.makedirs(args.preview, exist_ok=True)
        for k, f in figs.items():
            f.savefig(os.path.join(args.preview, f"{k}.png"), dpi=200)
    print("wrote", ", ".join(f"{k}.pdf" for k in figs), "to", args.out)


if __name__ == "__main__":
    main()
