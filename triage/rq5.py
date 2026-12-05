"""RQ5 on real projects (CWE-Bench-Java CVEs scanned by triage.scan_cwebench).

    python -m triage.rq5 prevalence     # how often an alert's data flow leaves the alerted file
    python -m triage.rq5 tps            # CodeQL alerts inside the CVE's fixed methods -> data/cwebench/tps.json

Prevalence is computed over all path alerts of the security-extended suite: an alert "depends on unseen code"
when a step of its data flow lies in a file other than the one with the alert (what a single-file triage prompt
would not show); "sanitizer-like" when such a step's text names an escape/encode/sanitize/validate/normalize
operation.
"""
from __future__ import annotations

import argparse
import csv
import glob
import json
import os
import re
from collections import Counter, defaultdict

BASE = os.path.join("data", "cwebench")
# A step that is a call (CodeQL prints it as "name(...) : Type") to a method named like a sanitizer.
SANITIZER_LIKE = re.compile(r"\b\w*(saniti|escap|encod|clean|filter|valid|normali|canonical|strip|safe|whitelist|"
                            r"allowlist)\w*\(\.\.\.\)", re.I)
# Rules of the study's categories plus their CodeQL relatives in security-extended.
RELEVANT = re.compile(r"^java/(path-injection|zipslip|command-line-injection|exec-tainted-environment|xss|"
                      r"relative-path-command|concatenated-command-line|sql-injection|ldap-injection|"
                      r"xml/xpath-injection|trust-boundary-violation|unsafe-url-forward|ssrf|"
                      r"tainted-path|groovy-injection|spel-expression-injection|mvel-expression-injection|"
                      r"template-injection|jexl-expression-injection|ognl-injection)")


def uri(loc):
    return loc["physicalLocation"]["artifactLocation"]["uri"].replace("\\", "/")


def line(loc):
    return loc["physicalLocation"].get("region", {}).get("startLine", 0)


def alerts(slug):
    path = os.path.join(BASE, slug, "results.sarif")
    with open(path, encoding="utf-8") as fh:
        sarif = json.load(fh)
    for run in sarif["runs"]:
        for r in run["results"]:
            if not r.get("codeFlows"):
                continue  # only data-flow (path) alerts are triaged by following a flow
            loc = r["locations"][0]
            step = lambda s: (uri(s), line(s), s.get("message", {}).get("text", ""))  # noqa: E731
            steps = [s["location"] for cf in r["codeFlows"] for tf in cf["threadFlows"] for s in tf["locations"]]
            first = [s["location"] for s in r["codeFlows"][0]["threadFlows"][0]["locations"]]
            yield {"rule": r["ruleId"], "file": uri(loc), "line": line(loc), "message": r["message"]["text"],
                   "steps": [step(s) for s in steps],          # all flows: used for prevalence
                   "first_flow": [step(s) for s in first]}     # one path, as a tool would show it


def scanned():
    return sorted(os.path.basename(os.path.dirname(p)) for p in glob.glob(os.path.join(BASE, "*", "results.sarif")))


def prevalence():
    rows, per_rule = [], defaultdict(Counter)
    for slug in scanned():
        for a in alerts(slug):
            other = [s for s in a["steps"] if s[0] != a["file"]]
            sani = [s for s in other if SANITIZER_LIKE.search(s[2])]
            rows.append((slug, a["rule"], bool(other), bool(sani)))
            c = per_rule["all" if not RELEVANT.match(a["rule"]) else a["rule"]]
            c["n"] += 1
            c["cross"] += bool(other)
            c["sani"] += bool(sani)
    n = len(rows)
    rel = [r for r in rows if RELEVANT.match(r[1])]
    print(f"projects scanned: {len(scanned())}; path alerts: {n}; in the study's injection categories: {len(rel)}")
    for label, xs in (("all path alerts", rows), ("injection categories", rel)):
        if xs:
            cross = sum(r[2] for r in xs)
            sani = sum(r[3] for r in xs)
            projects = len({r[0] for r in xs if r[2]})
            print(f"  {label}: flow leaves the alerted file in {cross}/{len(xs)} ({cross / len(xs):.0%}); "
                  f"through a sanitizer-like step in another file in {sani}/{len(xs)} ({sani / len(xs):.0%}); "
                  f"projects with such alerts: {projects}")
    print("\n| rule | alerts | flow leaves the file | sanitizer-like step elsewhere |\n|---|---|---|---|")
    for rule, c in sorted(per_rule.items(), key=lambda kv: -kv[1]["n"]):
        print(f"| {rule} | {c['n']} | {c['cross']} ({c['cross'] / c['n']:.0%}) | {c['sani']} ({c['sani'] / c['n']:.0%}) |")


def tps():
    fixes = defaultdict(list)
    with open(os.path.join("data", "cwebench_meta", "repo", "data", "fix_info.csv"), encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            if r["method_start"] and r["method_end"]:
                fixes[r["project_slug"]].append((r["file"].replace("\\", "/"), int(r["method_start"]),
                                                 int(r["method_end"]), r["method"]))
    found, summary = [], Counter()
    for slug in scanned():
        hits = []
        for a in alerts(slug):
            if not RELEVANT.match(a["rule"]):
                continue
            for f, start, end, method in fixes[slug]:
                if a["file"].endswith(f) or f.endswith(a["file"]):
                    if start <= a["line"] <= end:
                        hits.append({**a, "slug": slug, "fix_method": method})
                        break
        summary["CVEs with a TP alert" if hits else "CVEs without"] += 1
        found += hits
    with open(os.path.join(BASE, "tps.json"), "w", encoding="utf-8") as fh:
        json.dump(found, fh, indent=1)
    print(dict(summary), f"TP alerts: {len(found)}")
    for a in found:
        print(f"  {a['slug']}: {a['rule']} {a['file']}:{a['line']} ({a['fix_method']})")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=("prevalence", "tps"))
    {"prevalence": prevalence, "tps": tps}[ap.parse_args().cmd]()
