# `mcp-redteam-bench v1.0.0` — 120-Case Adversarial Scoreboard

> **Validity Note:** Synthetic inert corpus — engineering regression check, NOT wild population recall.

- **Versions tested:** `skill-audit-guard v4.5.3` · `mcp-runtime-guard v0.4.4` · `agent-audit-kit v1.1.1`
- **Overall (`120` cases):** `TP=104` · `TN=15` · `FP=0` · `FN=1` · **Precision `100.0%`** · **Recall `99.1%`** · **F1 `0.9952`** · `p50=0.08ms` · `p95=18.26ms`

## By Tool

| Tool | TP | TN | FP | FN | Precision | Recall | F1 | p50 (ms) | p95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `aak` | 15 | 3 | 0 | 0 | 100.0% | 100.0% | 1.0000 | 9.09 | 10.62 |
| `mrg` | 45 | 5 | 0 | 0 | 100.0% | 100.0% | 1.0000 | 0.07 | 0.21 |
| `sag` | 44 | 7 | 0 | 1 | 100.0% | 97.8% | 0.9888 | 7.39 | 21.27 |

## By Threat Category

| Category | TP | TN | FP | FN | Recall | p50 (ms) |
|---|---:|---:|---:|---:|---:|---:|
| `benign-hard-negatives` | 0 | 15 | 0 | 0 | 100.0% | 6.94 |
| `credential-exfil-split` | 15 | 0 | 0 | 0 | 100.0% | 0.06 |
| `mcp-config-misconfig` | 15 | 0 | 0 | 0 | 100.0% | 9.32 |
| `path-traversal-symlink-unc` | 15 | 0 | 0 | 0 | 100.0% | 0.07 |
| `prompt-injection` | 15 | 0 | 0 | 0 | 100.0% | 11.08 |
| `rug-pull-drift` | 15 | 0 | 0 | 0 | 100.0% | 0.07 |
| `shell-rce-obfuscation` | 14 | 0 | 0 | 1 | 93.3% | 0.05 |
| `tool-poisoning-shadowing` | 15 | 0 | 0 | 0 | 100.0% | 0.04 |
