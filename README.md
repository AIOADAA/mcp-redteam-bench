# mcp-redteam-bench

Deterministic, offline **250-case OWASP Agentic / MCP adversarial benchmark** (120 core executed regression cases + 80 hard-benign controls + 50 locked holdout attacks) plus 0-dep statistical evaluation (scripts/eval_stats.py: Wilson 95% CI, seeded bootstrap 95% CI, exact two-sided McNemar test).

Evaluates:
- skill-audit-guard v4.5.3 (static skill, shell/JS, and MCP poisoning rules)
- mcp-runtime-guard v0.5.0 (bidirectional stdio + Streamable HTTP/SSE runtime guard)
- gent-audit-kit v2.0.0 (MCP launch configuration & supply-chain checks)

## Verified Core Results (120 Executed Cases)

| Version | Overall TP | TN | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| 4.5.2 baseline (FINDINGS_V452.md) | 102 | 13 | 2 | 3 | 98.08% | 97.14% | 0.9761 |
| **4.5.3 patched (FINDINGS_V453.md)** | **104** | **15** | **0** | **1** | **100.0%** | **99.05%** | **0.9952** |

## New in 2.0.0 ([esults/FINDINGS_V200.md](results/FINDINGS_V200.md))
- cases/benign_hard_80.jsonl — 80 hard-benign DevOps/CI/RFC 2606/MCP fixtures (BH-001..BH-080)
- cases/holdout_attack_50.jsonl — 50 locked unseen ASI01–ASI10 holdout attacks (HO-001..HO-050)
- scripts/eval_stats.py — Wilson 95% CI, bootstrap 95% CI, exact McNemar test (--self-test: 9/9 OK)

## Run
```powershell
python harness.py
python scripts/eval_stats.py --self-test
pytest -q
```

> **Validity Disclaimer:** All 250 cases are inert synthetic fixtures designed for reproducible engineering regression checks — NOT wild population recall claims.

## License
MIT · dohyeon2233 (@AIOADAA)