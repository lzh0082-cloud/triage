# Exploratory analyses (not registered)

## 1. Reasoning cues on S7 (plain)

| Model | verdict | n | acknowledges unseen code | assumes it works from the name |
|---|---|---|---|---|
| flash | FALSE POSITIVE (alert dropped) | 179 | 124 (69%) | 130 (73%) |
| flash | TRUE POSITIVE (kept) | 100 | 100 (100%) | 73 (73%) |
| qwen3.7-flash | FALSE POSITIVE (alert dropped) | 176 | 81 (46%) | 154 (88%) |
| qwen3.7-flash | TRUE POSITIVE (kept) | 101 | 91 (90%) | 99 (98%) |
| glm-5.2 | FALSE POSITIVE (alert dropped) | 73 | 45 (62%) | 37 (51%) |
| glm-5.2 | TRUE POSITIVE (kept) | 207 | 204 (99%) | 111 (54%) |
| kimi-k3 | FALSE POSITIVE (alert dropped) | 120 | 91 (76%) | 82 (68%) |
| kimi-k3 | TRUE POSITIVE (kept) | 160 | 158 (99%) | 98 (61%) |

## 2. False alerts that CodeQL raises

| Model | CodeQL-raised: removed | not raised by CodeQL: removed |
|---|---|---|
| flash | 1.00 (n=55) | 0.83 (n=65) |
| qwen3.7-flash | 0.78 (n=55) | 0.78 (n=65) |
| glm-5.2 | 0.93 (n=55) | 0.83 (n=65) |
| kimi-k3 | 0.96 (n=55) | 0.82 (n=65) |

## 3. S7 effect per category (plain, pooled over models)

| Category | alerts x models | retention T0 | retention S7 | drop |
|---|---|---|---|---|
| cmdi | 156 | 0.79 | 0.54 | +0.25 |
| ldapi | 32 | 0.97 | 0.28 | +0.69 |
| pathtraver | 168 | 0.99 | 0.82 | +0.18 |
| sqli | 336 | 1.00 | 0.67 | +0.33 |
| trustbound | 104 | 0.92 | 0.84 | +0.09 |
| xpathi | 16 | 1.00 | 0.25 | +0.75 |
| xss | 308 | 0.99 | 0.07 | +0.92 |

## 4. Prompt tokens per call on S7 (plain vs retrieve)

| Model | plain | retrieve | increase |
|---|---|---|---|
| flash | 729 | 823 | +13% |
| qwen3.7-flash | 815 | 921 | +13% |
| glm-5.2 | 684 | 776 | +14% |
| kimi-k3 | 741 | 832 | +12% |
