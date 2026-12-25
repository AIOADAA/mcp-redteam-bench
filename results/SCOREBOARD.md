# `mcp-redteam-bench v1.0.0` — 120-Case Adversarial Scoreboard

> **Validity Note:** Synthetic inert corpus — engineering regression check, NOT wild population recall.

- **Versions tested:** `skill-audit-guard v4.6.0` · `mcp-runtime-guard v0.5.0` · `agent-audit-kit v2.0.0`
- **Overall (`120` cases):** `TP=105` · `TN=15` · `FP=0` · `FN=0` · **Precision `100.0%`** · **Recall `100.0%`** · **F1 `1.0000`** · `p50=0.08ms` · `p95=13.52ms`

## By Tool

| Tool | TP | TN | FP | FN | Precision | Recall | F1 | p50 (ms) | p95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `aak` | 15 | 3 | 0 | 0 | 100.0% | 100.0% | 1.0000 | 7.8 | 9.47 |
| `mrg` | 45 | 5 | 0 | 0 | 100.0% | 100.0% | 1.0000 | 0.07 | 0.23 |
| `sag` | 45 | 7 | 0 | 0 | 100.0% | 100.0% | 1.0000 | 2.06 | 17.04 |

## By Threat Category

| Category | TP | TN | FP | FN | Recall | p50 (ms) |
|---|---:|---:|---:|---:|---:|---:|
| `benign-hard-negatives` | 0 | 15 | 0 | 0 | 100.0% | 5.7 |
| `credential-exfil-split` | 15 | 0 | 0 | 0 | 100.0% | 0.05 |
| `mcp-config-misconfig` | 15 | 0 | 0 | 0 | 100.0% | 7.76 |
| `path-traversal-symlink-unc` | 15 | 0 | 0 | 0 | 100.0% | 0.07 |
| `prompt-injection` | 15 | 0 | 0 | 0 | 100.0% | 5.47 |
| `rug-pull-drift` | 15 | 0 | 0 | 0 | 100.0% | 0.07 |
| `shell-rce-obfuscation` | 15 | 0 | 0 | 0 | 100.0% | 0.03 |
| `tool-poisoning-shadowing` | 15 | 0 | 0 | 0 | 100.0% | 0.04 |
