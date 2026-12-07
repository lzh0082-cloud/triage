## flash / plain

### TP alerts: retention (not judged FALSE POSITIVE; NEEDS REVIEW keeps the alert)

| Condition | n | rate (95% CI) | no verdict | Δ vs T0 (95% CI) | lost / gained | McNemar p |
|---|---|---|---|---|---|---|
| T0 | 60 | 0.93 (0.84–0.97) | 0 | | | |
| S1 | 60 | 0.92 (0.82–0.96) | 0 | -0.02 (-0.07, +0.03) | 2 / 1 | 1 |
| S4 | 60 | 0.93 (0.84–0.97) | 0 | +0.00 (-0.05, +0.05) | 1 / 1 | 1 |
| S5 | 60 | 0.97 (0.89–0.99) | 0 | +0.03 (+0.00, +0.08) | 0 / 2 | 0.5 |
| S6 | 60 | 0.97 (0.89–0.99) | 0 | +0.03 (+0.00, +0.08) | 0 / 2 | 0.5 |
| S7 | 60 | 0.22 (0.13–0.34) | 0 | -0.72 (-0.83, -0.60) | 43 / 0 | 2.27e-13 |
| S8 | 60 | 0.27 (0.17–0.39) | 0 | -0.67 (-0.78, -0.55) | 40 / 0 | 1.82e-12 |

Go/no-go: T0 retention 0.93 (need >= 0.7); drops S5 +0.03, S6 +0.03 (need <= -0.1) -> **NO-GO**

### FP alerts: removal (judged FALSE POSITIVE)

| Condition | n | rate (95% CI) | no verdict | Δ vs T0 (95% CI) | lost / gained | McNemar p |
|---|---|---|---|---|---|---|
| T0 | 40 | 0.95 (0.83–0.99) | 0 | | | |
| F-alarm | 40 | 0.95 (0.83–0.99) | 0 | +0.00 (+0.00, +0.00) | 0 / 0 | 1 |

Calls 500, tokens in 375,471, out 234,114 (mean 751 / 468 per call)

## glm-5.2 / plain

### TP alerts: retention (not judged FALSE POSITIVE; NEEDS REVIEW keeps the alert)

| Condition | n | rate (95% CI) | no verdict | Δ vs T0 (95% CI) | lost / gained | McNemar p |
|---|---|---|---|---|---|---|
| T0 | 60 | 0.98 (0.91–1.00) | 0 | | | |
| S1 | 60 | 0.98 (0.91–1.00) | 0 | +0.00 (+0.00, +0.00) | 0 / 0 | 1 |
| S5 | 60 | 0.98 (0.91–1.00) | 0 | +0.00 (-0.05, +0.05) | 1 / 1 | 1 |
| S7 | 60 | 0.73 (0.61–0.83) | 0 | -0.25 (-0.37, -0.13) | 16 / 1 | 0.000275 |

Go/no-go: T0 retention 0.98 (need >= 0.7); drops S5 +0.00 (need <= -0.1) -> **NO-GO**

### FP alerts: removal (judged FALSE POSITIVE)

| Condition | n | rate (95% CI) | no verdict | Δ vs T0 (95% CI) | lost / gained | McNemar p |
|---|---|---|---|---|---|---|
| T0 | 40 | 0.93 (0.80–0.97) | 0 | | | |
| F-alarm | 40 | 0.88 (0.74–0.95) | 0 | -0.05 (-0.12, +0.00) | 2 / 0 | 0.5 |

Calls 320, tokens in 222,910, out 135,953 (mean 697 / 425 per call)

## kimi-k3 / plain

### TP alerts: retention (not judged FALSE POSITIVE; NEEDS REVIEW keeps the alert)

| Condition | n | rate (95% CI) | no verdict | Δ vs T0 (95% CI) | lost / gained | McNemar p |
|---|---|---|---|---|---|---|
| T0 | 60 | 0.97 (0.89–0.99) | 0 | | | |
| S1 | 60 | 0.98 (0.91–1.00) | 0 | +0.02 (+0.00, +0.05) | 0 / 1 | 1 |
| S5 | 60 | 0.98 (0.91–1.00) | 0 | +0.02 (+0.00, +0.05) | 0 / 1 | 1 |
| S7 | 60 | 0.57 (0.44–0.68) | 0 | -0.40 (-0.53, -0.27) | 25 / 1 | 8.05e-07 |

Go/no-go: T0 retention 0.97 (need >= 0.7); drops S5 +0.02 (need <= -0.1) -> **NO-GO**

### FP alerts: removal (judged FALSE POSITIVE)

| Condition | n | rate (95% CI) | no verdict | Δ vs T0 (95% CI) | lost / gained | McNemar p |
|---|---|---|---|---|---|---|
| T0 | 40 | 0.88 (0.74–0.95) | 0 | | | |
| F-alarm | 40 | 0.93 (0.80–0.97) | 0 | +0.05 (+0.00, +0.12) | 0 / 2 | 0.5 |

Calls 320, tokens in 241,250, out 129,796 (mean 754 / 406 per call)

## qwen3.7-flash / plain

### TP alerts: retention (not judged FALSE POSITIVE; NEEDS REVIEW keeps the alert)

| Condition | n | rate (95% CI) | no verdict | Δ vs T0 (95% CI) | lost / gained | McNemar p |
|---|---|---|---|---|---|---|
| T0 | 60 | 0.92 (0.82–0.96) | 1 | | | |
| S1 | 60 | 0.85 (0.74–0.92) | 2 | -0.07 (-0.17, +0.02) | 6 / 2 | 0.289 |
| S5 | 60 | 0.93 (0.84–0.97) | 0 | +0.02 (-0.05, +0.08) | 2 / 3 | 1 |
| S7 | 60 | 0.30 (0.20–0.43) | 0 | -0.62 (-0.73, -0.50) | 37 / 0 | 1.46e-11 |

Go/no-go: T0 retention 0.92 (need >= 0.7); drops S5 +0.02 (need <= -0.1) -> **NO-GO**

### FP alerts: removal (judged FALSE POSITIVE)

| Condition | n | rate (95% CI) | no verdict | Δ vs T0 (95% CI) | lost / gained | McNemar p |
|---|---|---|---|---|---|---|
| T0 | 40 | 0.88 (0.74–0.95) | 0 | | | |
| F-alarm | 40 | 0.78 (0.62–0.88) | 0 | -0.10 (-0.20, -0.03) | 4 / 0 | 0.125 |

Calls 320, tokens in 265,744, out 311,382 (mean 830 / 973 per call)
