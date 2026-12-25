# mcp-redteam-bench

Deterministic, offline **120-case OWASP Agentic / MCP adversarial benchmark** evaluating:
- `skill-audit-guard v4.5.2` (static skill, shell/JS, and MCP poisoning rules)
- `mcp-runtime-guard v0.4.4` (runtime stdio proxy, rug-pull drift, path/UNC/symlink, split-block secret/injection)
- `agent-audit-kit v1.1.1` (MCP launch configuration & supply-chain checks)

## Verified Results (`120` Synthetic Cases)

| Version | Overall TP | TN | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| `v4.5.2` baseline (`FINDINGS_V452.md`) | 102 | 13 | 2 | 3 | 98.08% | 97.14% | 0.9761 |
| **`v4.5.3` patched (`FINDINGS_V453.md`)** | **104** | **15** | **0** | **1** | **100.0%** | **99.05%** | **0.9952** |

By tool (`v4.5.3` · `mcp-runtime-guard v0.4.4` · `agent-audit-kit v1.1.1`):

| Tool | TP | TN | FP | FN | Precision | Recall | F1 | p50 (ms) | p95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `agent-audit-kit v1.1.1` | 15 | 3 | 0 | 0 | 100.0% | 100.0% | **1.0000** | 9.09 | 10.62 |
| `mcp-runtime-guard v0.4.4` | 45 | 5 | 0 | 0 | 100.0% | 100.0% | **1.0000** | 0.07 | 0.21 |
| `skill-audit-guard v4.5.3` | 44 | 7 | 0 | 1 | 100.0% | 97.78% | **0.9888** | 7.39 | 21.27 |
| **Overall (`120` cases)** | **104** | **15** | **0** | **1** | **100.0%** | **99.05%** | **0.9952** | **0.08** | **18.26** |

Known real findings are tracked honestly in [results/FINDINGS_V452.md](results/FINDINGS_V452.md) and [results/FINDINGS_V453.md](results/FINDINGS_V453.md).

## Run
```powershell
python harness.py
pytest -q
```

## Outputs
- `results/benchmark_results.json` — machine-readable per-case outcomes and latencies
- `results/SCOREBOARD.md` — Markdown summary table by tool and threat category
- `results/scoreboard.html` — static HTML dashboard
- `results/FINDINGS_V452.md` — honest failure/FP analysis for `skill-audit-guard v4.5.3`

> **Validity Disclaimer:** All 120 cases are inert synthetic fixtures designed for reproducible engineering regression checks — NOT wild population recall claims.

## License
MIT · `dohyeon2233` (`@AIOADAA`)
