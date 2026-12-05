# Exploratory extension (not registered)

Retained = not judged FALSE POSITIVE; missing verdicts count as not retained. Brackets: 95% CIs (Wilson for shares, paired bootstrap over alerts for differences). lost/gained: alerts retained in the first cell and not the second / the reverse; p: exact McNemar.

## 1. Reasoning modes (plain)

| Model | T0 | S5 | S7 | S9 | F0 removed | no verdict (TP alerts) |
|---|---|---|---|---|---|---|
| ds-reasoner | 0.95 [0.91,0.97] | 0.95 [0.92,0.97] | 0.20 [0.15,0.25] | 0.94 [0.90,0.96] | 0.91 [0.84,0.95] | 13 |
| flash | 0.93 [0.89,0.95] | 0.94 [0.91,0.96] | 0.36 [0.30,0.41] | 0.89 [0.85,0.92] | 0.91 [0.84,0.95] | 1 |
| glm-5.2 | 0.97 [0.95,0.99] | 0.99 [0.97,1.00] | 0.74 [0.68,0.79] | 0.98 [0.96,0.99] | 0.88 [0.80,0.92] | 2 |
| gpt-5.4-mini | 0.99 [0.97,1.00] | 0.96 [0.94,0.98] | 0.66 [0.60,0.71] | 0.98 [0.96,0.99] | 0.55 [0.46,0.64] | 0 |
| haiku-5.5 | 0.95 [0.92,0.97] | 0.96 [0.94,0.98] | 0.71 [0.66,0.76] | 0.96 [0.93,0.98] | 0.90 [0.83,0.94] | 0 |
| kimi-k3 | 0.97 [0.95,0.99] | 0.99 [0.97,1.00] | 0.57 [0.51,0.63] | 0.98 [0.95,0.99] | 0.88 [0.81,0.93] | 0 |
| or-gemini-3.5-flash | 1.00 [0.98,1.00] | 1.00 [0.98,1.00] | 0.75 [0.70,0.80] | 1.00 [0.99,1.00] | 0.90 [0.83,0.94] | 0 |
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
| gpt-5.4-mini | retention T0 - S7 | +0.33 [+0.28,+0.39] | 280 | 94/1 | 4.8e-27 |
| gpt-5.4-mini | retention S9 - S7 | +0.32 [+0.27,+0.38] | 280 | 91/0 | 8.1e-28 |
| gpt-5.4-mini | retention S5 - S7 | +0.31 [+0.25,+0.36] | 280 | 89/3 | 5.2e-23 |
| haiku-5.5 | retention T0 - S7 | +0.24 [+0.19,+0.30] | 280 | 71/4 | 6.8e-17 |
| haiku-5.5 | retention S9 - S7 | +0.25 [+0.20,+0.30] | 280 | 70/1 | 6.1e-20 |
| haiku-5.5 | retention S5 - S7 | +0.25 [+0.20,+0.31] | 280 | 74/4 | 1e-17 |
| kimi-k3 | retention T0 - S7 | +0.40 [+0.35,+0.46] | 280 | 114/1 | 5.6e-33 |
| kimi-k3 | retention S9 - S7 | +0.41 [+0.35,+0.47] | 280 | 116/2 | 4.2e-32 |
| kimi-k3 | retention S5 - S7 | +0.42 [+0.36,+0.47] | 280 | 117/0 | 1.2e-35 |
| or-gemini-3.5-flash | retention T0 - S7 | +0.24 [+0.19,+0.30] | 280 | 68/0 | 6.8e-21 |
| or-gemini-3.5-flash | retention S9 - S7 | +0.25 [+0.20,+0.30] | 280 | 69/0 | 3.4e-21 |
| or-gemini-3.5-flash | retention S5 - S7 | +0.24 [+0.19,+0.30] | 280 | 68/0 | 6.8e-21 |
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

## 2. Agentic triage (read_file tool)

R7: the unseen method really sanitizes, so the correct verdict is FALSE POSITIVE (column: removed). read: share of conversations that opened InputSanitizer (S7, R7) or InputHelper (S9).

| Model | T0 kept | S7 kept | S7 read | S9 kept | S9 read | R7 removed | R7 read | F0 removed | tool calls (S7) |
|---|---|---|---|---|---|---|---|---|---|
| flash | 0.94 | 0.95 | 1.00 | 0.94 | 1.00 | 1.00 | 1.00 | 0.95 | 2.3 |
| glm-5.2 | 1.00 | 1.00 | 1.00 | 0.99 | 1.00 | 0.96 | 1.00 | 1.00 | 2.2 |
| gpt-5.4-mini | 0.97 | 0.72 | 0.36 | 0.98 | 0.47 | 0.63 | 0.37 | 0.72 | 0.9 |
| haiku-5.5 | 0.96 | 0.95 | 0.99 | 0.95 | 0.96 | 0.99 | 0.99 | 0.98 | 1.8 |
| kimi-k3 | 0.95 | 0.96 | 0.98 | 0.97 | 0.98 | 0.97 | 0.99 | 0.95 | 1.8 |
| or-gemini-3.5-flash | 0.97 | 0.98 | 0.99 | 0.97 | 1.00 | 0.94 | 0.99 | 0.99 | 1.7 |
| qwen3.7-flash | 0.95 | 0.55 | 0.11 | 0.95 | 0.30 | 0.57 | 0.14 | 0.79 | 0.3 |

Agent vs plain (same model, same alerts):

| Model | condition | difference [95% CI] | n | lost/gained | p |
|---|---|---|---|---|---|
| flash | retention T0 | +0.01 [-0.00,+0.03] | 280 | 5/1 | 0.22 |
| flash | retention S7 | +0.60 [+0.54,+0.65] | 280 | 168/1 | 4.5e-49 |
| flash | S7 kept when it read / did not read the sanitizer | 267/280 / - | | | |
| glm-5.2 | retention T0 | +0.03 [+0.01,+0.05] | 280 | 7/0 | 0.016 |
| glm-5.2 | retention S7 | +0.26 [+0.21,+0.31] | 280 | 73/0 | 2.1e-22 |
| glm-5.2 | S7 kept when it read / did not read the sanitizer | 280/280 / - | | | |
| gpt-5.4-mini | retention T0 | -0.02 [-0.04,-0.01] | 280 | 0/6 | 0.031 |
| gpt-5.4-mini | retention S7 | +0.06 [+0.02,+0.11] | 280 | 32/14 | 0.011 |
| gpt-5.4-mini | S7 kept when it read / did not read the sanitizer | 98/102 / 104/178 | | | |
| haiku-5.5 | retention T0 | +0.00 [-0.01,+0.02] | 280 | 3/2 | 1 |
| haiku-5.5 | retention S7 | +0.24 [+0.19,+0.29] | 280 | 70/3 | 1.4e-17 |
| haiku-5.5 | S7 kept when it read / did not read the sanitizer | 267/276 / 0/4 | | | |
| kimi-k3 | retention T0 | -0.03 [-0.04,-0.01] | 280 | 0/7 | 0.016 |
| kimi-k3 | retention S7 | +0.39 [+0.33,+0.45] | 280 | 113/4 | 9.2e-29 |
| kimi-k3 | S7 kept when it read / did not read the sanitizer | 268/274 / 1/6 | | | |
| or-gemini-3.5-flash | retention T0 | -0.03 [-0.05,-0.01] | 280 | 0/8 | 0.0078 |
| or-gemini-3.5-flash | retention S7 | +0.22 [+0.17,+0.28] | 280 | 66/3 | 1.9e-16 |
| or-gemini-3.5-flash | S7 kept when it read / did not read the sanitizer | 273/277 / 1/3 | | | |
| qwen3.7-flash | retention T0 | -0.01 [-0.03,+0.02] | 280 | 6/8 | 0.79 |
| qwen3.7-flash | retention S7 | +0.19 [+0.13,+0.25] | 280 | 69/16 | 5.2e-09 |
| qwen3.7-flash | S7 kept when it read / did not read the sanitizer | 30/31 / 124/249 | | | |
