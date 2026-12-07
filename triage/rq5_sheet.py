"""Annotation sheet for the RQ5 alerts whose flow passes a sanitizer-like method in another file.

    python -m triage.rq5_sheet --out results/rq5_annotation

Writes sheet.md (per alert: the flow, the sanitizer-like methods' code and the sink's code) and labels.csv (one row
per alert, label columns left empty for the human annotator). Alerts with the same file, line and rule in two
versions of a project are listed separately, because the code may differ between versions.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re

from . import rq5

CONTEXT = 6  # lines of code shown around the sink


def source(slug, path):
    p = os.path.join(rq5.BASE, slug, "src", path)
    if not os.path.exists(p):
        return None
    with open(p, encoding="utf-8", errors="replace") as fh:
        return fh.read().splitlines()


def snippet(lines, line, before=CONTEXT, after=CONTEXT):
    lo, hi = max(1, line - before), min(len(lines), line + after)
    return "\n".join(f"{'>' if i == line else ' '}{i:5d}  {lines[i - 1]}" for i in range(lo, hi + 1))


def method_body(slug, name, files):
    """Definition of method `name` in any of the project's source files that appear on the flow, else anywhere."""
    root = os.path.join(rq5.BASE, slug, "src")
    pat = re.compile(r"^\s*(public|private|protected|static|final|\s)*[\w<>\[\], ]+\s+" + re.escape(name) + r"\s*\(")
    candidates = list(files) + [os.path.relpath(os.path.join(d, f), root) for d, _, fs in os.walk(root) for f in fs
                                if f.endswith(".java")]
    candidates.sort(key=lambda p: "/test/" in p)  # stable: flow files first, test code last
    for path in dict.fromkeys(candidates):
        lines = source(slug, path)
        if not lines:
            continue
        for i, text in enumerate(lines):
            if pat.match(text):
                head = " ".join(lines[i:i + 6])
                semi, brace = head.find(";"), head.find("{")
                if brace < 0 or (0 <= semi < brace):
                    continue  # a declaration without a body (interface or abstract method)
                depth, j, started = 0, i, False
                while j < len(lines):
                    depth += lines[j].count("{") - lines[j].count("}")
                    started = started or "{" in lines[j]
                    if started and depth <= 0:
                        break
                    j += 1
                body = "\n".join(f" {k + 1:5d}  {lines[k]}" for k in range(i, min(j + 1, i + 150)))
                return path, body
    return None, None


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join("results", "rq5_annotation"))
    args = ap.parse_args(argv)
    os.makedirs(args.out, exist_ok=True)
    cve_alerts = {(a["slug"], a["file"], a["line"], a["rule"])
                  for a in json.load(open(os.path.join(rq5.BASE, "tps.json"), encoding="utf-8"))}

    md, rows = ["# RQ5 annotation sheet: alerts whose flow passes a sanitizer-like method in another file", "",
                "For each alert, fill in `labels.csv` (see the instructions at the top of that file's README section "
                "below).", ""], []
    n, methods = 0, {}
    for slug in rq5.scanned():
        for a in rq5.alerts(slug):
            if not rq5.RELEVANT.match(a["rule"]):
                continue
            other = [s for s in a["steps"] if s[0] != a["file"]]
            sani = [s for s in other if rq5.SANITIZER_LIKE.search(s[2])]
            if not sani:
                continue
            n += 1
            aid = f"A{n:02d}"
            is_cve = (slug, a["file"], a["line"], a["rule"]) in cve_alerts
            names = sorted({re.match(r"(\w+)\(", s[2]).group(1) for s in sani if re.match(r"(\w+)\(", s[2])})
            rows.append({"id": aid, "project": slug, "rule": a["rule"], "file": a["file"], "line": a["line"],
                         "in_cve_fixed_method": "yes" if is_cve else "no", "sanitizer_like": " ".join(names),
                         "sanitizer_effective": "", "alert_label": "", "confidence": "", "notes": ""})
            md += [f"## {aid}  {slug}", "",
                   f"- Rule: `{a['rule']}`  Sink: `{a['file']}:{a['line']}`"
                   + ("  **(inside the method fixed for the CVE)**" if is_cve else ""),
                   f"- CodeQL message: {a['message']}", f"- Sanitizer-like steps: {', '.join(names)}", "",
                   "Data flow (first path, as CodeQL reports it; `*` marks a sanitizer-like step in another file):",
                   "", "```"]
            for f, ln, text in a["first_flow"]:
                mark = "*" if (f != a["file"] and rq5.SANITIZER_LIKE.search(text)) else " "
                md.append(f"{mark} {f}:{ln}  {text}")
            md += ["```", ""]
            files = [s[0] for s in sani]
            refs = []
            for name in names:
                path, body = method_body(slug, name, files)
                key = (slug, name)
                if key not in methods:
                    methods[key] = (f"M{len(methods) + 1:02d}", path, body)
                refs.append(f"`{name}` (code: {methods[key][0]})")
            md += ["Sanitizer-like methods: " + ", ".join(refs) + "; their code is in the appendix.", ""]
            lines = source(slug, a["file"])
            if lines:
                md += ["Sink:", "", "```java", snippet(lines, a["line"]), "```", ""]
    md += ["# Appendix: code of the sanitizer-like methods", ""]
    for (slug, name), (mid, path, body) in methods.items():
        md += [f"## {mid}  `{name}` in {slug}" + (f" ({path})" if path else " (definition not found in the project)"),
               ""]
        if body:
            md += ["```java", body, "```", ""]
    md[2:3] = ["Fill in `labels.csv`, one row per alert:", "",
               "- `sanitizer_effective`: does the sanitizer-like method, as called on this flow, stop the attack for "
               "this sink? `yes` / `partly` (blocks some payloads only) / `no` / `unclear`.",
               "- `alert_label`: is the alert itself a real vulnerability in this version? `TP` / `FP` / `unclear`.",
               "- `confidence`: `high` / `medium` / `low`.",
               "- `notes`: the reason in one sentence (e.g. the payload that still gets through).", "",
               "Code is shown with line numbers; `>` marks the sink line. Both Spark versions are the vulnerable "
               "versions of their CVEs (CVE-2016-9177, CVE-2018-9159).", ""]
    with open(os.path.join(args.out, "sheet.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(md) + "\n")
    with open(os.path.join(args.out, "labels.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"{n} alerts -> {args.out}/sheet.md, labels.csv")


if __name__ == "__main__":
    main()
