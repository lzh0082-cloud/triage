#!/bin/bash
# 2026-12-05: Gemini 3.5 Flash agent condition, all 1233 conversations via Google AI Studio (GEMINI_DIRECT=1), same
# model name and thinking level as the OpenRouter cells. The 41 earlier OpenRouter conversations are kept aside in
# results/agent_or-gemini-3.5-flash.openrouter_partial41 and not used.
cd "$(dirname "$0")/.."
export GEMINI_DIRECT=1
for pass in 1 2; do
  .venv/bin/python -u -W ignore -m triage.agent --models or-gemini-3.5-flash --workers 2 --budget 110 --out results/agent_or-gemini-3.5-flash
done
echo ALL_DONE
