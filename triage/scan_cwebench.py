"""Scan the selected CWE-Bench-Java CVEs with CodeQL (RQ5).

    python -m triage.scan_cwebench            # data/cwebench_meta/selected.csv -> data/cwebench/<slug>/

For each CVE: fetch only the buggy commit, build a CodeQL database without a build and without dependency
fetching (so no project code or build plugin is ever executed), and run the Java security-extended suite.
Resumable: a CVE whose results.sarif exists is skipped.
"""
from __future__ import annotations

import csv
import os
import shutil
import subprocess
import sys
import time

GIT = r"C:\Program Files\Git\cmd\git.exe"
CODEQL = os.path.abspath(os.path.join("tools", "codeql", "codeql.exe"))
OUT = os.path.join("data", "cwebench")
ENV = dict(os.environ, CODEQL_EXTRACTOR_JAVA_OPTION_BUILDLESS_DEPENDENCY_FETCHING="false",
           GIT_TERMINAL_PROMPT="0")


def sh(args, cwd=None, timeout=3600):
    r = subprocess.run(args, cwd=cwd, env=ENV, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError(f"{args[0]} {args[1]} failed: {(r.stderr or r.stdout)[-400:]}")
    return r.stdout


def scan(row: dict) -> str:
    slug = row["project_slug"]
    base = os.path.join(OUT, slug)
    sarif = os.path.join(base, "results.sarif")
    if os.path.exists(sarif):
        return "cached"
    src, db = os.path.join(base, "src"), os.path.join(base, "db")
    if os.path.exists(base):
        shutil.rmtree(base)
    os.makedirs(src)
    sh([GIT, "init", "-q"], cwd=src)
    sh([GIT, "fetch", "-q", "--depth", "1", row["github_url"] + ".git", row["buggy_commit_id"]], cwd=src)
    sh([GIT, "checkout", "-q", "FETCH_HEAD"], cwd=src)
    sh([CODEQL, "database", "create", db, "--language=java", "--build-mode=none", f"--source-root={src}",
        "--threads=0", "--overwrite"])
    sh([CODEQL, "database", "analyze", db, "codeql/java-queries:codeql-suites/java-security-extended.qls",
        "--format=sarif-latest", f"--output={sarif}", "--threads=0"])
    shutil.rmtree(db, ignore_errors=True)  # keep the source and the results; databases are large
    return "scanned"


def main():
    with open(os.path.join("data", "cwebench_meta", "selected.csv"), encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    for i, row in enumerate(rows, 1):
        t = time.time()
        try:
            status = scan(row)
        except Exception as e:  # report and continue with the next CVE
            status = f"FAILED: {e}"
        print(f"[{i}/{len(rows)}] {row['project_slug']}: {status} ({time.time() - t:.0f}s)", flush=True)
    sys.exit(0)


if __name__ == "__main__":
    main()
