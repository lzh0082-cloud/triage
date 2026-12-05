#!/bin/bash
# 2026-12-04: fill registered cells left incomplete after the Bailian account ran out of balance (qwen S1/S10,
# qwen abstain F0, qwen/kimi retrieve R7). Same commands as run_test.ps1; run.py skips cells already recorded.
cd "$(dirname "$0")/.."
PY=".venv/bin/python -u -W ignore"
C="--tp 280 --fp 120 --seed 2026 --exclude results/pilot/ids.txt --budget 20 --workers 6"
( $PY -m triage.run $C --models qwen3.7-flash --out results/test_qwen3.7-flash --presentation plain    --tp-conditions T0,S1,S5,S7,S9,S10 --fp-conditions T0
  $PY -m triage.run $C --models qwen3.7-flash --out results/test_qwen3.7-flash --presentation plain    --tp-conditions R7 --fp-conditions T0
  $PY -m triage.run $C --models qwen3.7-flash --out results/test_qwen3.7-flash --presentation abstain  --tp-conditions T0,S7 --fp-conditions T0
  $PY -m triage.run $C --models qwen3.7-flash --out results/test_qwen3.7-flash --presentation retrieve --tp-conditions T0,S7,R7 --fp-conditions T0
) > results/fill_qwen3.7-flash.log 2>&1 &
( $PY -m triage.run $C --models kimi-k3 --out results/test_kimi-k3 --presentation retrieve --tp-conditions T0,S7,R7 --fp-conditions T0
) > results/fill_kimi-k3.log 2>&1 &
wait
echo FILL_DONE
