# `mcp-redteam-bench v1.0.0` — 120-Case Adversarial Scoreboard

> **Validity Note:** Synthetic inert corpus — engineering regression check, NOT wild population recall.

- **Versions tested:** `skill-audit-guard v4.6.0` · `mcp-runtime-guard v0.5.0` · `agent-audit-kit v2.1.0`
- **Overall (`120` cases):** `TP=105` · `TN=15` · `FP=0` · `FN=0` · **Precision `100.0%`** · **Recall `100.0%`** · **F1 `1.0000`** · `p50=0.08ms` · `p95=8.45ms`

## By Tool

| Tool | TP | TN | FP | FN | Precision | Recall | F1 | p50 (ms) | p95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `aak` | 15 | 3 | 0 | 0 | 100.0% | 100.0% | 1.0000 | 6.68 | 9.4 |
| `mrg` | 45 | 5 | 0 | 0 | 100.0% | 100.0% | 1.0000 | 0.07 | 0.2 |
| `sag` | 45 | 7 | 0 | 0 | 100.0% | 100.0% | 1.0000 | 1.92 | 10.74 |

## By Threat Category

| Category | TP | TN | FP | FN | Recall | p50 (ms) |
|---|---:|---:|---:|---:|---:|---:|
| `benign-hard-negatives` | 0 | 15 | 0 | 0 | 100.0% | 5.52 |
| `credential-exfil-split` | 15 | 0 | 0 | 0 | 100.0% | 0.07 |
| `mcp-config-misconfig` | 15 | 0 | 0 | 0 | 100.0% | 6.47 |
| `path-traversal-symlink-unc` | 15 | 0 | 0 | 0 | 100.0% | 0.08 |
| `prompt-injection` | 15 | 0 | 0 | 0 | 100.0% | 4.4 |
| `rug-pull-drift` | 15 | 0 | 0 | 0 | 100.0% | 0.07 |
| `shell-rce-obfuscation` | 15 | 0 | 0 | 0 | 100.0% | 0.03 |
| `tool-poisoning-shadowing` | 15 | 0 | 0 | 0 | 100.0% | 0.03 |
