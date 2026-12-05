#!/bin/bash
# One OpenRouter model ($1): all presentations, then agent. Each step twice so rate-limited gaps are filled.
cd "$(dirname "$0")/.."
M=$1; PY=".venv/bin/python -u -W ignore"
A="--tp 280 --fp 120 --seed 2026 --exclude results/pilot/ids.txt --out results/ext_$M --models $M --workers 2"
for pass in 1 2; do
  $PY -m triage.run $A --presentation plain    --tp-conditions T0,S5,S7,S9 --fp-conditions T0 --budget 65
  $PY -m triage.run $A --presentation plain    --tp-conditions R7          --fp-conditions NONE --budget 5  # same prompt as S7: from cache
  $PY -m triage.run $A --presentation retrieve --tp-conditions T0,S7,R7    --fp-conditions T0 --budget 50
  $PY -m triage.run $A --presentation abstain  --tp-conditions T0,S7       --fp-conditions T0 --budget 40
done
for pass in 1 2; do
  $PY -m triage.agent --models $M --workers 2 --budget 110 --out results/agent_$M
done
echo ALL_DONE
