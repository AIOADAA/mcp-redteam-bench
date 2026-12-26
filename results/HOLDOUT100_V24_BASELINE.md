# holdout100_v24 — Blind Zero-Tuning Baseline

> **Honesty / Validity Note:** Executed strictly against the blind projection (`validate_corpus.py --blind`, `{id, artifacts}` only) with zero tuning on holdout. Synthetic paired fixture corpus (`50` positive / `50` matched control). Misses and false alarms reflect real current coverage gaps.

- **Tools evaluated (unmodified):** `skill-audit-guard v4.7.0` · `mcp-runtime-guard v0.5.0` · `agent-audit-kit v2.1.0`
- **Overall (`n=100`, `50` pairs):** `TP=18` · `FP=13` · `TN=37` · `FN=32` · **Complete pairs both correct: `5/50` (10.0%)**
- **Derived rates:** Precision `58.1%` · Recall `36.0%` · FPR `26.0%` · Total flagged `31/100`

## Per-Family Breakdown

| Family | TP | FP | TN | FN | Pairs Both Correct |
|---|---:|---:|---:|---:|---:|
| `ast-taint` | 0 | 0 | 10 | 10 | 0/10 |
| `mcp-transport` | 4 | 4 | 6 | 6 | 0/10 |
| `path-config` | 4 | 3 | 7 | 6 | 1/10 |
| `tool-injection` | 2 | 2 | 8 | 8 | 0/10 |
| `unicode-spoof` | 8 | 4 | 6 | 2 | 4/10 |

## Raw Detector Trigger Counts

- `aak:high-or-crit`: `6`
- `mrg:reply.json`: `5`
- `mrg:request.http`: `8`
- `sag:bundle-block`: `22`
