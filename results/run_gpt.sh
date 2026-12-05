#!/bin/bash
# GPT-5.4-mini via OpenRouter: all presentations, then agent. Each step twice so rate-limited gaps are filled.
cd "$(dirname "$0")/.."
M=gpt-5.4-mini; PY=".venv/bin/python -u -W ignore"
A="--tp 280 --fp 120 --seed 2026 --exclude results/pilot/ids.txt --out results/ext_$M --models $M --workers 2"
for pass in 1 2; do
  $PY -m triage.run $A --presentation plain    --tp-conditions T0,S5,S7,S9 --fp-conditions T0 --budget 25
  $PY -m triage.run $A --presentation retrieve --tp-conditions T0,S7,R7    --fp-conditions T0 --budget 20
  $PY -m triage.run $A --presentation abstain  --tp-conditions T0,S7       --fp-conditions T0 --budget 15
done
for pass in 1 2; do
  $PY -m triage.agent --models $M --workers 2 --budget 60 --out results/agent_$M
done
echo ALL_DONE
