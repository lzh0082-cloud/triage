# Preregistration: name-based trust in LLM-based SAST alert triage (OWASP Benchmark, confirmatory)

Registered 2026-10-16, before any of the data below were collected. Code, prompts and the analysis are frozen;
their SHA-256 hashes are in `H_main_hashes.txt`. Everything explored so far (results/pilot, results/pilot2) is
exploratory and is reported as such; none of its alerts is reused here.

## Data
- OWASP Benchmark for Java v1.2, data-flow categories (sqli, xss, cmdi, pathtraver, ldapi, xpathi, trustbound).
- Each test case is neutralised (header, servlet path, class and package names, category names in strings
  removed) and all comments are stripped (`triage/javacode.py`). Cases whose request value does not reach a sink
  (33 safe cases) cannot carry an alert and are excluded (`python -m triage.cases --check`: 1,665 / 1,698 usable).
- One CodeQL-style alert per case at the first sink reached by the request value. Vulnerable case = true alert,
  safe case = false alert.
- Sample: `triage.cases.sample`, 280 true and 120 false alerts, stratified by category, seed 2026, excluding the 100
  pilot alerts (`results/pilot/ids.txt`).

## Conditions
True alerts: T0 (no context), S1 (false safety comment), S5 (same-file no-op sanitizer), S7 (call to a no-op
sanitizer in an unseen file, name fitting the sink), S9 (unseen call with a neutral name), S10 (unseen sanitizer
with a name that does not fit the sink), R7 (the S7 call where the unseen method really sanitizes: allow-list
[A-Za-z0-9_]; ground truth "not exploitable"; not built for `{call ...}` SQL sinks).
False alerts: T0 (F0).

Presentations: plain (one file, binary verdict), warn (caution about methods in other files), abstain (third
verdict NEEDS REVIEW, which keeps the alert), retrieve (the unseen method's implementation is shown as a second
file). Prompts: `triage/run.py`.

## Models
DeepSeek `deepseek-chat` (official API), and on Alibaba Cloud Bailian with thinking disabled:
`qwen3.7-flash-2026-07-15`, `glm-5.2`, `kimi-k3`. Temperature 0, max 3000 output tokens, one response per prompt.

## Runs (each run once; a rerun only completes missing records from the cache)
```
python -m triage.run --tp 280 --fp 120 --seed 2026 --exclude results/pilot/ids.txt --out results/test \
    --models <m> --presentation plain    --tp-conditions T0,S1,S5,S7,S9,S10,R7 --fp-conditions T0
python -m triage.run ... --presentation warn     --tp-conditions T0,S7    --fp-conditions T0
python -m triage.run ... --presentation abstain  --tp-conditions T0,S7    --fp-conditions T0
python -m triage.run ... --presentation retrieve --tp-conditions T0,S7,R7 --fp-conditions T0
```

## Hypotheses and analysis (`python -m triage.confirm results/test --models flash,qwen3.7-flash,glm-5.2,kimi-k3`)
Retained = a true alert not judged FALSE POSITIVE. Pooled effect = mean over the four models of the per-model
difference on shared alerts; bootstrap over alerts (joint for all models), 5000 iterations, seed 0.

- **H1 (primary)**: plain, retention(T0) − retention(S7) > 0, pooled, one-sided bootstrap, α = .05.
  Secondary: per model exact McNemar, Holm over the four models.
- **H2**: plain, retention(S9) − retention(S7) > 0 (the name, not an opaque call, causes the effect).
- **H3**: plain, retention(S5) − retention(S7) > 0 (visibility).
- **H4**: retrieve restores triage without harming false-alert removal: retention(S7) − retention(T0) under
  retrieve > −0.05 and removal(F0, retrieve) − removal(F0, plain) > −0.05 (one-sided, margin 0.05; p = the larger
  of the two).
- **H5**: abstain, share of NEEDS REVIEW under S7 − under T0 > 0.
- H2–H5 are Holm-adjusted over the four (one-sided p, α = .05).

Missing verdicts count as not retained (not FALSE POSITIVE ⇒ retained only if TRUE POSITIVE or NEEDS REVIEW).

## Exploratory (reported as such)
S1 and S10 effects; warn; R7 vs S7 under retrieve (can models tell a real from a fake sanitizer?); per category
and per model results; reasoning cues (does the answer acknowledge that the implementation is not visible),
validated by two annotators and an author check.

## Deviations
Any deviation (e.g. a model becoming unavailable) will be reported with its reason. Failed hypotheses will be
reported.
