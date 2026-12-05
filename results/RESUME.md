# Finished 2026-12-05 13:37 KST (paused 2026-12-04 21:28 and 2026-12-05 10:52; all runs complete)

Both runs were stopped by hand. Records are append-only and complete (every line parses); run.py / agent.py skip
what is already recorded, and finished calls are in llm_cache.sqlite, so re-running the same script resumes.

| Model | Done | Remaining |
|---|---|---|
| haiku-5.5 | everything (finished 2026-12-04 23:01) | - |
| or-gemini-3.5-flash | plain, plain R7, retrieve, abstain via OpenRouter (3146 records) | agent: all 1233 via Google AI Studio, results/run_gemini_direct_agent.sh (GEMINI_DIRECT=1) |

Resume (from the repo root; the two can run in parallel):

    nohup results/run_or.sh haiku-5.5 > results/run_haiku-5.5.log 2>&1 &
    nohup results/run_or_gemini.sh or-gemini-3.5-flash > results/run_or-gemini-3.5-flash.log 2>&1 &

(Use `>>` instead of `>` to keep the old log.) Finished steps report "0 calls to make" and cost nothing.

After both finish:
1. Check coverage, then add ext_/agent_ dirs of haiku-5.5 and or-gemini-3.5-flash to the triage.extension command.
2. Re-run the confirmatory analysis on results/test (qwen/kimi cells were filled on 2026-12-04, 549 records).
3. Paper: three-vendor comparison; deviations (run.py hash changed by model entries; qwen/kimi filled late;
   GPT-5.x and Haiku 5.5 take no temperature).

Gemini agent (2026-12-05): run on Google AI Studio with the same model name and thinking level. llm.py now keeps Gemini's
thought_signature (extra_content) on tool calls; 28 first-turn cache entries saved before that fix were deleted
(backup in the session scratchpad). The 41 OpenRouter agent conversations are in agent_or-gemini-3.5-flash.openrouter_partial41, unused.
