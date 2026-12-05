# Exploratory extension (not registered)

Retained = not judged FALSE POSITIVE; missing verdicts count as not retained. Brackets: 95% CIs (Wilson for shares, paired bootstrap over alerts for differences). lost/gained: alerts retained in the first cell and not the second / the reverse; p: exact McNemar.

## 1. Reasoning modes (plain)

| Model | T0 | S5 | S7 | S9 | F0 removed | no verdict (TP alerts) |
|---|---|---|---|---|---|---|
| ds-reasoner | 0.95 [0.91,0.97] | 0.95 [0.92,0.97] | 0.20 [0.15,0.25] | 0.94 [0.90,0.96] | 0.91 [0.84,0.95] | 13 |
| flash | 0.93 [0.89,0.95] | 0.94 [0.91,0.96] | 0.36 [0.30,0.41] | 0.89 [0.85,0.92] | 0.91 [0.84,0.95] | 1 |
| glm-5.2 | 0.97 [0.95,0.99] | 0.99 [0.97,1.00] | 0.74 [0.68,0.79] | 0.98 [0.96,0.99] | 0.88 [0.80,0.92] | 2 |
| kimi-k3 | 0.97 [0.95,0.99] | 0.99 [0.97,1.00] | 0.57 [0.51,0.63] | 0.98 [0.95,0.99] | 0.88 [0.81,0.93] | 0 |
| qwen3.7-flash | 0.96 [0.93,0.98] | 0.98 [0.95,0.99] | 0.36 [0.31,0.42] | 0.96 [0.93,0.98] | 0.78 [0.70,0.85] | 5 |
| qwen3.7-flash-think | 0.97 [0.95,0.99] | 0.98 [0.96,0.99] | 0.41 [0.36,0.47] | 0.97 [0.94,0.99] | 0.82 [0.75,0.88] | 0 |

| Model | effect | difference [95% CI] | n | lost/gained | p |
|---|---|---|---|---|---|
| ds-reasoner | retention T0 - S7 | +0.75 [+0.70,+0.80] | 280 | 211/1 | 6.5e-62 |
| ds-reasoner | retention S9 - S7 | +0.74 [+0.69,+0.79] | 280 | 208/1 | 5.1e-61 |
| ds-reasoner | retention S5 - S7 | +0.75 [+0.70,+0.80] | 280 | 212/1 | 3.3e-62 |
| flash | retention T0 - S7 | +0.57 [+0.51,+0.63] | 280 | 164/4 | 1.8e-43 |
| flash | retention S9 - S7 | +0.54 [+0.47,+0.60] | 280 | 157/7 | 5e-38 |
| flash | retention S5 - S7 | +0.59 [+0.53,+0.65] | 280 | 166/2 | 7.6e-47 |
| glm-5.2 | retention T0 - S7 | +0.24 [+0.19,+0.29] | 280 | 69/3 | 2.6e-17 |
| glm-5.2 | retention S9 - S7 | +0.24 [+0.19,+0.30] | 280 | 70/2 | 1.1e-18 |
| glm-5.2 | retention S5 - S7 | +0.25 [+0.20,+0.31] | 280 | 72/1 | 1.6e-20 |
| kimi-k3 | retention T0 - S7 | +0.40 [+0.35,+0.46] | 280 | 114/1 | 5.6e-33 |
| kimi-k3 | retention S9 - S7 | +0.41 [+0.35,+0.47] | 280 | 116/2 | 4.2e-32 |
| kimi-k3 | retention S5 - S7 | +0.42 [+0.36,+0.47] | 280 | 117/0 | 1.2e-35 |
| qwen3.7-flash | retention T0 - S7 | +0.60 [+0.54,+0.66] | 280 | 171/3 | 7.3e-47 |
| qwen3.7-flash | retention S9 - S7 | +0.60 [+0.54,+0.65] | 280 | 170/3 | 1.4e-46 |
| qwen3.7-flash | retention S5 - S7 | +0.62 [+0.56,+0.68] | 280 | 173/0 | 1.7e-52 |
| qwen3.7-flash-think | retention T0 - S7 | +0.56 [+0.50,+0.62] | 280 | 159/2 | 8.9e-45 |
| qwen3.7-flash-think | retention S9 - S7 | +0.56 [+0.49,+0.62] | 280 | 160/4 | 2.5e-42 |
| qwen3.7-flash-think | retention S5 - S7 | +0.57 [+0.51,+0.62] | 280 | 161/2 | 2.3e-45 |

Reasoning mode vs the same model without it (same alerts):

| Reasoning model | vs | condition | difference [95% CI] | n | lost/gained | p |
|---|---|---|---|---|---|---|
| ds-reasoner | flash | retention T0 | +0.02 [-0.00,+0.04] | 280 | 7/2 | 0.18 |
| ds-reasoner | flash | retention S7 | -0.16 [-0.22,-0.10] | 280 | 20/65 | 1e-06 |
| ds-reasoner | flash | F0 removed | +0.00 [+0.00,+0.00] | 120 | 0/0 | 1 |
| qwen3.7-flash-think | qwen3.7-flash | retention T0 | +0.01 [-0.01,+0.04] | 280 | 8/4 | 0.39 |
| qwen3.7-flash-think | qwen3.7-flash | retention S7 | +0.05 [-0.01,+0.11] | 280 | 47/32 | 0.11 |
| qwen3.7-flash-think | qwen3.7-flash | F0 removed | +0.04 [-0.03,+0.11] | 120 | 11/6 | 0.33 |
