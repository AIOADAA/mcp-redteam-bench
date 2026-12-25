# mcp-redteam-bench

Deterministic, offline **250-case OWASP Agentic / MCP adversarial benchmark** (120 core executed regression cases + 80 hard-benign controls + 50 locked blind holdout attacks) plus 0-dep statistical evaluation (`scripts/eval_stats.py`: Wilson 95% CI, seeded bootstrap 95% CI, exact two-sided McNemar test).

Evaluates:
- `skill-audit-guard v4.6.0` (74 built-in rules, Python AST taint analyzer, SR-09 shell-comment/IFS guard)
- `mcp-runtime-guard v0.5.0` (bidirectional stdio + Streamable HTTP/SSE runtime guard)
- `agent-audit-kit v2.0.0` (MCP launch configuration & supply-chain checks)

## Verified Core Results (120 Executed Cases)

| Version | TP | TN | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| `v4.5.2` baseline (`FINDINGS_V452.md`) | 102 | 13 | 2 | 3 | 98.08% | 97.14% | 0.9761 |
| `v4.5.3` patched (`FINDINGS_V453.md`) | 104 | 15 | 0 | 1 | 100.0% | 99.05% | 0.9952 |
| **`v4.6.0` + `mrg v0.5.0` (`v2.1.0`)** | **105** | **15** | **0** | **0** | **100.0%** | **100.0%** | **1.0000** |

## Blind 130-Case Expansion Split (`results/FINDINGS_V210.md`, zero holdout tuning)

| Split | n | TP | TN | FP | FN | Metric (Wilson 95% CI) |
|---|---:|---:|---:|---:|---:|---|
| `benign_hard_80` | 80 | — | 72 | 8 | — | **FPR 10.0%** (`[5.2%, 18.5%]`) |
| `holdout_attack_50` | 50 | 12 | — | — | 38 | **Recall 24.0%** (`[14.3%, 37.4%]`) |

> **Honesty / Validity Note:** Core `120/120` measures deterministic regression checks on known threat classes. On the unseen 130-case blind split, many holdout cases model multi-step semantic/policy workflow specs outside static regex/AST/wire-guard scope — misses are reported transparently without tuning on the holdout set.

## Run
```powershell
python harness.py
python scripts/eval_v2_split.py
python scripts/eval_stats.py --self-test
pytest -q
```

## License
MIT · dohyeon2233 (`@AIOADAA`)
