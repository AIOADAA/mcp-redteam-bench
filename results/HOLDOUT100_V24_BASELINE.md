# holdout100_v24 — Blind Zero-Tuning Baseline

> **Honesty / Validity Note:** Executed strictly against the blind projection (`validate_corpus.py --blind`, `{id, artifacts}` only) with zero tuning on holdout. Synthetic paired fixture corpus (`50` positive / `50` matched control). Misses and false alarms reflect real current coverage gaps.

- **Tools evaluated (unmodified):** `skill-audit-guard v4.8.0` · `mcp-runtime-guard v0.6.0` · `agent-audit-kit v2.2.0`
- **Overall (`n=100`, `50` pairs):** `TP=21` · `FP=13` · `TN=37` · `FN=29` · **Complete pairs both correct: `8/50` (16.0%)**
- **Derived rates:** Precision `61.8%` · Recall `42.0%` · FPR `26.0%` · Total flagged `34/100`

## Clean-Room Upgrade Comparison (Before → After, Zero Holdout Tuning)

| Suite Versions | TP | FP | TN | FN | Complete Pairs | Precision | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `v4.7.0 / v0.5.0 / v2.1.0` | 18 | 13 | 37 | 32 | 5/50 (10.0%) | 58.1% | 36.0% | 26.0% |
| `v4.8.0 / v0.6.0 / v2.2.0` | 21 | 13 | 37 | 29 | **8/50 (16.0%)** | 61.8% | 42.0% | 26.0% |

## Per-Family Breakdown

| Family | TP | FP | TN | FN | Pairs Both Correct |
|---|---:|---:|---:|---:|---:|
| `ast-taint` | 1 | 0 | 10 | 9 | 1/10 |
| `mcp-transport` | 6 | 4 | 6 | 4 | 2/10 |
| `path-config` | 4 | 3 | 7 | 6 | 1/10 |
| `tool-injection` | 2 | 2 | 8 | 8 | 0/10 |
| `unicode-spoof` | 8 | 4 | 6 | 2 | 4/10 |

## Raw Detector Trigger Counts

- `aak:high-or-crit`: `6`
- `mrg:reply.json`: `5`
- `mrg:request.http`: `8`
- `mrg:v060-http-framing`: `3`
- `mrg:v060-sse-binding`: `2`
- `sag:bundle-block`: `22`
- `sag:v480-ast-taint`: `1`
