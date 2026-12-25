# mcp-redteam-bench

Deterministic, offline **120-case OWASP Agentic / MCP adversarial benchmark** evaluating:
- `skill-audit-guard v4.5.2` (static skill, shell/JS, and MCP poisoning rules)
- `mcp-runtime-guard v0.4.4` (runtime stdio proxy, rug-pull drift, path/UNC/symlink, split-block secret/injection)
- `agent-audit-kit v1.1.1` (MCP launch configuration & supply-chain checks)

## Verified Baseline (`v1.0.0`, 120 Synthetic Cases)

| Tool | TP | TN | FP | FN | Precision | Recall | F1 | p50 (ms) | p95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `agent-audit-kit v1.1.1` | 15 | 3 | 0 | 0 | 100.0% | 100.0% | **1.0000** | 9.96 | 14.09 |
| `mcp-runtime-guard v0.4.4` | 45 | 5 | 0 | 0 | 100.0% | 100.0% | **1.0000** | 0.09 | 0.26 |
| `skill-audit-guard v4.5.2` | 42 | 5 | 2 | 3 | 95.45% | 93.33% | **0.9438** | 5.38 | 19.87 |
| **Overall (`120` cases)** | **102** | **13** | **2** | **3** | **98.08%** | **97.14%** | **0.9761** | **0.10** | **14.09** |

Known real findings surfaced in `skill-audit-guard v4.5.2` are tracked honestly in [results/FINDINGS_V452.md](results/FINDINGS_V452.md) rather than suppressed to chase a 100% score.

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
