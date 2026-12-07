#!/bin/bash
# 2026-12-07 (exploratory, after review): warn presentation for the three Bailian models, same sample and settings
# as the registered test (deepseek-chat already has it). Records go to results/test_<model>, merged into results/test.
cd "$(dirname "$0")/.."
PY=".venv/bin/python -u -W ignore"
C="--tp 280 --fp 120 --seed 2026 --exclude results/pilot/ids.txt --budget 30 --workers 6 --presentation warn"
for m in qwen3.7-flash glm-5.2 kimi-k3; do
  ( for pass in 1 2; do $PY -m triage.run $C --models $m --out results/test_$m --tp-conditions T0,S7 --fp-conditions T0; done
  ) > results/warn_$m.log 2>&1 &
done
wait
echo WARN_DONE
