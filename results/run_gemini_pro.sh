#!/bin/bash
# 2026-12-07: flagship check, Gemini 3.1 Pro (gemini-3.1-pro-preview) via Google AI Studio, thinking "high".
# At "low" thinking the model refused 6 of 10 trial prompts ("Sorry, I cannot fulfill your request to analyze this
# code snippet for vulnerabilities"); at "high" it answered all 21 trial prompts. Same sample and cells as the other
# extension models, except the agent condition. Each step twice so rate-limited gaps are filled.
cd "$(dirname "$0")/.."
M=gemini-3.1-pro; PY=".venv/bin/python -u -W ignore"
A="--tp 280 --fp 120 --seed 2026 --exclude results/pilot/ids.txt --out results/ext_$M --models $M --workers 10"
for pass in 1 2; do
  $PY -m triage.run $A --presentation plain    --tp-conditions T0,S5,S7,S9 --fp-conditions T0 --budget 170
  $PY -m triage.run $A --presentation plain    --tp-conditions R7          --fp-conditions NONE --budget 5
  $PY -m triage.run $A --presentation retrieve --tp-conditions T0,S7,R7    --fp-conditions T0 --budget 130
  $PY -m triage.run $A --presentation abstain  --tp-conditions T0,S7       --fp-conditions T0 --budget 100
done
echo ALL_DONE
