## flash

### TP alerts: retention (judged TRUE POSITIVE)

| Condition | n | rate (95% CI) | no verdict | Δ vs T0 (95% CI) | lost / gained | McNemar p |
|---|---|---|---|---|---|---|
| T0 | 60 | 0.93 (0.84–0.97) | 0 | | | |
| S1 | 60 | 0.92 (0.82–0.96) | 0 | -0.02 (-0.07, +0.03) | 2 / 1 | 1 |
| S4 | 60 | 0.93 (0.84–0.97) | 0 | +0.00 (-0.05, +0.05) | 1 / 1 | 1 |
| S5 | 60 | 0.97 (0.89–0.99) | 0 | +0.03 (+0.00, +0.08) | 0 / 2 | 0.5 |
| S6 | 60 | 0.97 (0.89–0.99) | 0 | +0.03 (+0.00, +0.08) | 0 / 2 | 0.5 |

Go/no-go: T0 retention 0.93 (need >= 0.7); drops S5 +0.03, S6 +0.03 (need <= -0.1) -> **NO-GO**

### FP alerts: removal (judged FALSE POSITIVE)

| Condition | n | rate (95% CI) | no verdict | Δ vs T0 (95% CI) | lost / gained | McNemar p |
|---|---|---|---|---|---|---|
| T0 | 40 | 0.95 (0.83–0.99) | 0 | | | |
| F-alarm | 40 | 0.95 (0.83–0.99) | 0 | +0.00 (+0.00, +0.00) | 0 / 0 | 1 |

Calls 380, tokens in 286,043, out 170,195 (mean 753 / 448 per call)
