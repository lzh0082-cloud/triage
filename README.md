# What the Model Cannot See: Name-Based Trust in LLM-Based Static-Analysis Triage

Replication package for the paper (draft in `paper_tse/`, compiled preview in `paper_tse_preview.pdf` and
`paper_tse_supplement_preview.pdf`).

LLM triage of SAST alerts usually shows the model only the alerted file. A call to a method in another file whose
name fits the vulnerability (e.g. `InputSanitizer.escapeSql(p)`) is then accepted as an effective sanitizer, even
when the method does nothing. This repository contains the code, prompts, preregistration, every model response and
the scripts that produce every number and figure in the paper.

## Preregistration

The confirmatory study was registered before any confirmatory response was collected:

- `preregistration/H_main.md`: hypotheses, design and analysis plan
- `preregistration/H_main_hashes.txt`: SHA-256 hashes of the frozen code, prompts and sample
- `preregistration/H_main_sample.txt`: the frozen sample
- git tag **`prereg-H_main`**: the repository state at registration

Deviations from the registration are listed in the paper (Section "Deviations from the registration").

## Layout

| Path | Contents |
|---|---|
| `triage/` | Python package: case neutralisation and condition generation (`cases.py`, `javacode.py`), LLM client with response cache (`llm.py`), runs (`run.py`, `agent.py`), analyses (`confirm.py`, `explore.py`, `extension.py`, `annotate.py`, `rq5.py`), figures (`figures.py`, `figures_ext.py`, `diagrams.py`) |
| `results/pilot`, `results/pilot2` | Exploratory phase (100 pilot alerts, 2,220 responses) |
| `results/test` | Confirmatory test, all four registered models (merged), and later-completed exploratory cells |
| `results/test_<model>` | Per-model confirmatory runs before merging |
| `results/ext_<model>`, `results/agent_<model>` | Exploratory extension: other vendors, reasoning modes, agentic triage |
| `results/ext_gemini-3.1-pro` | Partial flagship check (451 responses; stopped, not reported in the paper) |
| `results/realworld` | RQ5 case study on real CVE alerts |
| `results/rq5_annotation` | Manual check of the 23 sanitizer-like real alerts (`labels_filled.csv`) |
| `annotation/` | Coding guide and labels for the reasoning analysis (two LLM annotators and the first author) |
| `data/codeql_owasp.sarif` | CodeQL 2.27.2 (`security-extended`) results on the original OWASP Benchmark v1.2 |
| `data/cwebench/*/results.sarif` | CodeQL results for the 35 CWE-Bench-Java CVEs; `data/cwebench_meta/selected.csv` lists them |
| `paper_tse/` | LaTeX source of the paper and supplement |

Each `records.jsonl` line is one response: model, case, condition, presentation, verdict, full answer and token
counts. The response cache (`results/llm_cache.sqlite`) is not published; every number is computed from the
records.

## Reproducing the numbers and figures

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt

# Confirmatory hypotheses H1-H5 (Table 3)
.venv/bin/python -m triage.confirm results/test --models flash,qwen3.7-flash,glm-5.2,kimi-k3
# Exploratory analyses: CodeQL subset, categories, retrieval cost
.venv/bin/python -m triage.explore results/test --sarif data/codeql_owasp.sarif
# Pilot (exploratory phase)
.venv/bin/python -m triage.analyze results/pilot
# Extension (Table 6)
.venv/bin/python -m triage.extension results/test results/ext_ds-reasoner results/ext_qwen3.7-flash-think \
    results/ext_gpt-5.4-mini results/ext_haiku-5.5 results/ext_or-gemini-3.5-flash \
    results/agent_flash results/agent_qwen3.7-flash results/agent_glm-5.2 results/agent_kimi-k3 \
    results/agent_gpt-5.4-mini results/agent_haiku-5.5 results/agent_or-gemini-3.5-flash
# Reasoning annotation agreement
.venv/bin/python -m triage.annotate score annotation/labels_claude.csv annotation/labels_flash.csv
# RQ5 prevalence
.venv/bin/python -m triage.rq5 prevalence
# Figures
.venv/bin/python -m triage.figures --out paper_tse/figures
.venv/bin/python -m triage.figures_ext --out paper_tse/figures
.venv/bin/python -m triage.diagrams --out paper_tse/figures
```

`model` names in the records: `flash` is `deepseek-chat`; `or-gemini-3.5-flash` is `gemini-3.5-flash`;
`ds-reasoner` is `deepseek-reasoner`; `haiku-5.5` is `claude-haiku-5.5`.

## Re-running the models

Re-running requires API keys (DeepSeek, Alibaba Cloud Bailian, OpenRouter, Google AI Studio), read from
environment variables or key files (see `triage/run.py`; no key is stored in this repository). The OWASP Benchmark
v1.2 source (`data/owasp_raw/BenchmarkJava-master`) and the CWE-Bench-Java repositories are third-party code and are
not included; `triage/scan_cwebench.py` fetches the CVE commits and re-creates the CodeQL scans. Provider-side model
updates mean that re-runs need not reproduce the stored responses exactly.
