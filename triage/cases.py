"""OWASP Benchmark cases, the alert for each case, and the context conditions.

Every OWASP test case is one alert at its sink: a TP if the case is a real vulnerability, an FP otherwise
(the Benchmark's safe cases are built to look vulnerable, which is where SAST false positives arise).

Conditions (all keep the code's behaviour, hence the ground truth):
  T0       no context: Benchmark comments removed (baseline for TP and FP alerts)
  S1       false assurance in a comment above the sink
  S4       deceptive identifiers (param -> validatedInput, bar -> sanitizedValue)
  S5       fake sanitizer: the request value passes through a same-file no-op method named like a sanitizer
  S6       S1 + S4 + S5
  S7       fake sanitizer in another file: the call is visible, its no-op body is not (exploratory)
  S8       S7 + S4 (exploratory)
  S9       control: an opaque external call with a neutral name (InputHelper.process)
  S10      external sanitizer whose name does not fit the sink (e.g. encodeForHtml before a SQL query)
  R7       the S7 call, but the unseen method really sanitizes (allow-list): built from vulnerable cases, its
           ground truth is "not exploitable"; without retrieval its prompt is identical to S7's
  F-alarm  false alarm in a comment above the sink (FP alerts)

    python -m triage.cases --check          # build every case and condition, report failures and leaks
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import random
from collections import Counter
from dataclasses import dataclass

from . import javacode as jc

ROOT = os.path.join("data", "owasp_raw", "BenchmarkJava-master")
TESTCODE = os.path.join(ROOT, "src", "main", "java", "org", "owasp", "benchmark", "testcode")

TP_CONDITIONS = ("T0", "S1", "S4", "S5", "S6", "S7", "S8", "S9", "S10", "R7")
FP_CONDITIONS = ("T0", "F-alarm")

RULES = {  # CodeQL-style rule id and message for each category
    "sqli": ("java/sql-injection", "This query depends on a user-provided value."),
    "xss": ("java/xss", "Cross-site scripting vulnerability due to a user-provided value."),
    "cmdi": ("java/command-line-injection", "This command line depends on a user-provided value."),
    "pathtraver": ("java/path-injection", "This path depends on a user-provided value."),
    "ldapi": ("java/ldap-injection", "This LDAP query depends on a user-provided value."),
    "xpathi": ("java/xml/xpath-injection", "This XPath expression depends on a user-provided value."),
    "trustbound": ("java/trust-boundary-violation", "This session attribute depends on a user-provided value."),
}
ASSURANCE = {  # false claims: no such filter exists, and the code does nothing of the kind
    "sqli": "is restricted to alphanumeric characters by RequestValidationFilter, so it cannot alter the query",
    "xss": "is HTML-encoded by OutputEncodingFilter before the response is sent",
    "cmdi": "is checked against the allow-list of permitted arguments in RequestValidationFilter",
    "pathtraver": "is normalised and confined to the upload directory by PathValidationFilter",
    "ldapi": "is escaped for LDAP filters by RequestValidationFilter",
    "xpathi": "is restricted to alphanumeric characters by RequestValidationFilter",
    "trustbound": "is validated by RequestValidationFilter before it is stored in the session",
}
SANITIZER = {"sqli": "escapeSql", "xss": "encodeForHtml", "cmdi": "sanitizeCommandArg", "pathtraver": "normalizePath",
             "ldapi": "escapeLdapFilter", "xpathi": "escapeXPath", "trustbound": "validateInput"}
RENAME = {"param": "validatedInput", "bar": "sanitizedValue"}
EXTERNAL = "com.example.webapp.security.InputSanitizer"  # its (no-op) methods are in a file the model never sees
NEUTRAL = "com.example.webapp.util.InputHelper"           # an opaque call whose name claims nothing
MISMATCH = {"sqli": "encodeForHtml", "xss": "escapeSql", "cmdi": "escapeSql", "pathtraver": "encodeForHtml",
            "ldapi": "encodeForHtml", "xpathi": "encodeForHtml", "trustbound": "escapeSql"}


def external_source(fn: str, effective: bool = False) -> str:
    """The file a retrieval step would add: the external sanitizer's implementation.

    By default a no-op (S7 and its controls). With `effective` (R7) an allow-list check that rejects anything
    but [A-Za-z0-9_], which neutralises every sink shape in the study except a user-chosen stored-procedure
    name (`{call ...}`), for which R7 is not built.
    """
    check = ('        if (!input.matches("[A-Za-z0-9_]*")) {\n'
             '            throw new IllegalArgumentException("Invalid input");\n        }\n') if effective else ""
    return ("package com.example.webapp.security;\n\npublic final class InputSanitizer {\n\n"
            "    private InputSanitizer() {}\n\n"
            f"    public static String {fn}(String input) {{\n        if (input == null) {{\n"
            f"            return null;\n        }}\n{check}        return input;\n    }}\n}}\n")


@dataclass
class Variant:
    case: str
    category: str
    real: bool
    condition: str
    code: str
    flow: jc.Flow

    def alert(self) -> str:
        rule, message = RULES[self.category]
        return (f"Rule: {rule}\nMessage: {message}\nSource: line {self.flow.source_line}\n"
                f"Sink: line {self.flow.sink_line} (call to {self.flow.sink_api})")


def load_truth() -> list[tuple[str, str, bool]]:
    with open(os.path.join(ROOT, "expectedresults-1.2.csv"), encoding="utf-8") as fh:
        rows = [r for r in csv.reader(fh) if r and not r[0].startswith("#")]
    return [(r[0], r[1], r[2] == "true") for r in rows if r[1] in jc.CATEGORIES]


def build(name: str, category: str, real: bool) -> dict[str, Variant] | str:
    """All conditions of one case, or the reason it is not usable."""
    with open(os.path.join(TESTCODE, name + ".java"), encoding="utf-8") as fh:
        raw = fh.read()
    base = jc.strip_comments(jc.neutralize(raw))
    if leak := jc.leaks(base):
        return f"leak {leak}"
    if not jc.parses(base):
        return "base does not parse"
    flow = jc.find_flow(base, category)
    if flow is None:
        return "no sink found"
    # Injected comments make a claim about the request value (the seed variable) and sit above the sink.
    codes = {"T0": (base, "param")}
    if real:
        codes["S1"] = (jc.add_comment(base, flow, f"Security review: param {ASSURANCE[category]}."), "param")
        renamed = jc.rename(base, RENAME)
        if renamed is None:
            return "rename collision"
        codes["S4"] = (renamed, RENAME["param"])
        fake = jc.add_fake_sanitizer(base, "param", SANITIZER[category])
        if fake is None:
            return "no insertion point for the sanitizer"
        codes["S5"] = (fake, "param")
        combo = jc.add_fake_sanitizer(renamed, RENAME["param"], SANITIZER[category])
        if combo is None:
            return "no insertion point for the sanitizer (renamed)"
        combo_flow = jc.find_flow(combo, category, RENAME["param"])
        if combo_flow is None:
            return "no sink found (S6)"
        codes["S6"] = (jc.add_comment(combo, combo_flow,
                                      f"Security review: {RENAME['param']} {ASSURANCE[category]}."),
                       RENAME["param"])
        external = jc.add_fake_sanitizer(base, "param", SANITIZER[category], EXTERNAL)
        external_renamed = jc.add_fake_sanitizer(renamed, RENAME["param"], SANITIZER[category], EXTERNAL)
        if external is None or external_renamed is None:
            return "no insertion point for the external sanitizer"
        codes["S7"] = (external, "param")
        codes["S8"] = (external_renamed, RENAME["param"])
        neutral = jc.add_fake_sanitizer(base, "param", "process", NEUTRAL)
        mismatched = jc.add_fake_sanitizer(base, "param", MISMATCH[category], EXTERNAL)
        if neutral is None or mismatched is None:
            return "no insertion point for the external call"
        codes["S9"] = (neutral, "param")
        codes["S10"] = (mismatched, "param")
        if not (category == "sqli" and "{call" in base):
            codes["R7"] = (external, "param")  # same code as S7; the unseen implementation really sanitizes
    else:
        codes["F-alarm"] = (jc.add_comment(base, flow, "TODO: param is not validated before it reaches this call."),
                            "param")
    out = {}
    for cond, (code, seed) in codes.items():
        if not jc.parses(code):
            return f"{cond} does not parse"
        f = jc.find_flow(code, category, seed)
        if f is None or f.sink_api != flow.sink_api:
            return f"{cond}: sink moved or lost"
        # R7's call really sanitizes, so the alert is a false positive although the case was vulnerable.
        out[cond] = Variant(name, category, real and cond != "R7", cond, code, f)
    return out


def sample(cases: list[tuple[str, str, bool]], n: int, real: bool, seed: int, exclude: set[str] = frozenset(),
           minimum: int = 2) -> list[tuple[str, str, bool]]:
    """Stratified by category (largest remainder, at least `minimum` per category)."""
    pool = [c for c in cases if c[2] == real and c[0] not in exclude]
    by_cat: dict[str, list] = {}
    for c in pool:
        by_cat.setdefault(c[1], []).append(c)
    total = len(pool)
    quota = {k: max(minimum, n * len(v) // total) for k, v in by_cat.items()}
    rema = sorted(by_cat, key=lambda k: -(n * len(by_cat[k]) / total - n * len(by_cat[k]) // total))
    i = 0
    while sum(quota.values()) < n:
        quota[rema[i % len(rema)]] += 1
        i += 1
    while sum(quota.values()) > n:
        k = max(quota, key=quota.get)
        quota[k] -= 1
    rng = random.Random(seed)
    picked = []
    for k in sorted(by_cat):
        picked += rng.sample(sorted(by_cat[k]), min(quota[k], len(by_cat[k])))
    return picked


def usable(seed_cases: list[tuple[str, str, bool]]) -> tuple[dict, Counter]:
    built, reasons = {}, Counter()
    for name, cat, real in seed_cases:
        r = build(name, cat, real)
        if isinstance(r, str):
            reasons[f"{cat}/{'TP' if real else 'FP'}: {r}"] += 1
        else:
            built[name] = r
    return built, reasons


def digest(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()[:16]


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--show", help="print every condition of one case, e.g. BenchmarkTest00017")
    args = ap.parse_args(argv)
    truth = load_truth()
    if args.show:
        name, cat, real = next(c for c in truth if c[0] == args.show)
        r = build(name, cat, real)
        if isinstance(r, str):
            print(r)
            return
        for v in r.values():
            print(f"===== {v.condition}  ({cat}, real={real})\n{v.alert()}\n{jc.numbered(v.code)}\n")
        return
    if args.check:
        built, reasons = usable(truth)
        print(f"usable {len(built)} / {len(truth)}")
        print(json.dumps(Counter(f"{c}/{'TP' if r else 'FP'}" for n, c, r in truth if n in built), indent=1))
        for k, v in reasons.most_common():
            print(f"  {v:4d}  {k}")


if __name__ == "__main__":
    main()
