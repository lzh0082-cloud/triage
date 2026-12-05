"""Compare the study's synthetic alerts with real CodeQL alerts on the OWASP Benchmark.

    python -m triage.codeql_check data/codeql_owasp.sarif

For each data-flow category: how many true / false cases CodeQL flags with the matching rule, and how often a
CodeQL alert sits on the sink line the study's alert uses (computed on the raw Benchmark file).
"""
from __future__ import annotations

import argparse
import json
import os
import re
from collections import defaultdict

from . import cases as cs
from . import javacode as jc

RULES = {"sqli": {"java/sql-injection"}, "xss": {"java/xss"}, "cmdi": {"java/command-line-injection"},
         "pathtraver": {"java/path-injection"}, "ldapi": {"java/ldap-injection"},
         "xpathi": {"java/xml/xpath-injection"}, "trustbound": {"java/trust-boundary-violation"}}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("sarif")
    args = ap.parse_args(argv)
    with open(args.sarif, encoding="utf-8") as fh:
        sarif = json.load(fh)
    alerts = defaultdict(set)  # case -> {(rule, line)}
    for run in sarif["runs"]:
        for r in run["results"]:
            loc = r["locations"][0]["physicalLocation"]
            m = re.search(r"(BenchmarkTest\d{5})\.java$", loc["artifactLocation"]["uri"])
            if m:
                alerts[m.group(1)].add((r["ruleId"], loc["region"]["startLine"]))
    stats = defaultdict(lambda: defaultdict(int))
    for name, cat, real in cs.load_truth():
        with open(os.path.join(cs.TESTCODE, name + ".java"), encoding="utf-8") as fh:
            raw = fh.read()
        hits = {line for rule, line in alerts[name] if rule in RULES[cat]}
        s = stats[(cat, real)]
        s["cases"] += 1
        s["flagged"] += bool(hits)
        flow = jc.find_flow(raw, cat)
        if hits and flow:
            s["same_line"] += flow.sink_line in hits
    print("| category | truth | cases | CodeQL flags | flagged at our sink line |")
    print("|---|---|---|---|---|")
    for (cat, real), s in sorted(stats.items()):
        print(f"| {cat} | {'TP' if real else 'FP'} | {s['cases']} | {s['flagged']} ({s['flagged'] / s['cases']:.0%}) | "
              f"{s['same_line']} / {s['flagged']} |")


if __name__ == "__main__":
    main()
