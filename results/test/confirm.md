# Registered confirmatory analysis

Models: flash, qwen3.7-flash, glm-5.2, kimi-k3

**H1** (primary) retention T0 - S7, pooled: +0.453 (95% CI +0.410, +0.496), n=280, one-sided p=0.0002 -> CONFIRMED

| Model | T0 | S7 | lost / gained | McNemar p | Holm p |
|---|---|---|---|---|---|
| flash | 0.93 | 0.36 | 164 / 4 | 1.75e-43 | 5.26e-43 |
| qwen3.7-flash | 0.96 | 0.36 | 171 / 3 | 7.33e-47 | 2.93e-46 |
| glm-5.2 | 0.97 | 0.74 | 69 / 3 | 2.64e-17 | 2.64e-17 |
| kimi-k3 | 0.97 | 0.57 | 114 / 1 | 5.59e-33 | 1.12e-32 |

| Hypothesis | Effect (pooled) | 95% CI | 90% CI lower | n | one-sided p | Holm p | Result |
|---|---|---|---|---|---|---|---|
| H2 retention S9 - S7 | +0.446 | (+0.402, +0.490) | | 280 | 0.0002 | 0.0008 | CONFIRMED |
| H3 retention S5 - S7 | +0.469 | (+0.427, +0.512) | | 280 | 0.0002 | 0.0008 | CONFIRMED |
| H5 NEEDS REVIEW S7 - T0 | +0.686 | (+0.646, +0.723) | | 280 | 0.0002 | 0.0008 | CONFIRMED |
| H4a retrieve: retention S7 - T0 | +0.023 | (+0.012, +0.036) | +0.013 | 280 | 0.0002 | | margin -0.05 |
| H4b removal F0 retrieve - plain | +0.000 | (+0.000, +0.000) | +0.000 | 120 | 0.0002 | | margin -0.05 |
| H4 (both margins) | | | | | 0.0002 | 0.0008 | CONFIRMED |
