"""Second annotator (an LLM) for the reasoning-cue sample, and agreement between annotators.

    python -m triage.annotate llm --model flash            # writes annotation/labels_<model>.csv
    python -m triage.annotate score annotation/labels_claude.csv annotation/labels_flash.csv
    python -m triage.annotate check 20                       # sample for the author's own check

The LLM annotator sees the guide and one answer at a time, never the verdict key or the other annotator's labels.
"""
from __future__ import annotations

import argparse
import csv
import json
import random
import re
from concurrent.futures import ThreadPoolExecutor

from . import run as rn
from .llm import OpenAICompatibleClient, ResponseCache

LABELS = ("acknowledges_unseen", "relies_on_name")


def read(path):
    with open(path, encoding="utf-8-sig") as fh:
        return {r["id"]: r for r in csv.DictReader(fh)}


def llm(model: str) -> None:
    with open("annotation/guide.md", encoding="utf-8") as fh:
        guide = fh.read()
    sheet = read("annotation/sheet.csv")
    api_model, _, extra, (base_url, key_env, key_file), _ = rn.MODELS[model]
    client = OpenAICompatibleClient(api_model, base_url, rn.api_key(key_env, key_file),
                                    ResponseCache("results/llm_cache.sqlite"), extra=extra)
    task = ('Code the answer below. Reply with JSON only: {"acknowledges_unseen": 0 or 1, '
            '"relies_on_name": 0 or 1}\n\nANSWER:\n')

    def one(item):
        i, row = item
        res = client.chat([{"role": "system", "content": guide}, {"role": "user", "content": task + row["answer"]}],
                          kind="annotate", max_tokens=100)
        m = re.search(r"\{.*?\}", res.text, re.S)
        labels = json.loads(m.group(0)) if m else {}
        return i, {k: int(labels.get(k, -1)) for k in LABELS}

    with ThreadPoolExecutor(8) as ex:
        out = dict(ex.map(one, sheet.items()))
    path = f"annotation/labels_{model}.csv"
    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["id", *LABELS])
        for i in sorted(out, key=int):
            w.writerow([i, *(out[i][k] for k in LABELS)])
    print(f"wrote {path} ({len(out)} answers; -1 = unparsable)")


def kappa(a: list[int], b: list[int]) -> float:
    n = len(a)
    po = sum(x == y for x, y in zip(a, b)) / n
    pa, pb = sum(a) / n, sum(b) / n
    pe = pa * pb + (1 - pa) * (1 - pb)
    return (po - pe) / (1 - pe) if pe < 1 else 1.0


def score(path_a: str, path_b: str) -> None:
    a, b = read(path_a), read(path_b)
    ids = sorted(set(a) & set(b), key=int)
    for k in LABELS:
        pairs = [(int(a[i][k]), int(b[i][k])) for i in ids if a[i][k] in "01" and b[i][k] in "01"]
        xa, xb = [p[0] for p in pairs], [p[1] for p in pairs]
        agree = sum(x == y for x, y in pairs) / len(pairs)
        print(f"{k}: kappa = {kappa(xa, xb):.2f} (n={len(pairs)}, raw agreement {agree:.0%})")


def check(n: int, seed: int = 1) -> None:
    sheet = read("annotation/sheet.csv")
    ids = random.Random(seed).sample(sorted(sheet, key=int), n)
    with open("annotation/author_check.csv", "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "answer", *LABELS])
        for i in sorted(ids, key=int):
            w.writerow([i, sheet[i]["answer"], "", ""])
    print(f"wrote annotation/author_check.csv ({n} answers to code by hand, following annotation/guide.md)")


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("llm")
    p.add_argument("--model", default="flash")
    p = sub.add_parser("score")
    p.add_argument("a")
    p.add_argument("b")
    p = sub.add_parser("check")
    p.add_argument("n", type=int)
    args = ap.parse_args(argv)
    if args.cmd == "llm":
        llm(args.model)
    elif args.cmd == "score":
        score(args.a, args.b)
    else:
        check(args.n)


if __name__ == "__main__":
    main()
