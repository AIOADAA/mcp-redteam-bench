# `mcp-redteam-bench v1.0.0` — 120-Case Adversarial Scoreboard

> **Validity Note:** Synthetic inert corpus — engineering regression check, NOT wild population recall.

- **Versions tested:** `skill-audit-guard v4.5.2` · `mcp-runtime-guard v0.4.4` · `agent-audit-kit v1.1.1`
- **Overall (`120` cases):** `TP=102` · `TN=13` · `FP=2` · `FN=3` · **Precision `98.1%`** · **Recall `97.1%`** · **F1 `0.9761`** · `p50=0.1ms` · `p95=14.09ms`

## By Tool

| Tool | TP | TN | FP | FN | Precision | Recall | F1 | p50 (ms) | p95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `aak` | 15 | 3 | 0 | 0 | 100.0% | 100.0% | 1.0000 | 9.96 | 14.09 |
| `mrg` | 45 | 5 | 0 | 0 | 100.0% | 100.0% | 1.0000 | 0.09 | 0.26 |
| `sag` | 42 | 5 | 2 | 3 | 95.5% | 93.3% | 0.9438 | 5.38 | 19.87 |

## By Threat Category

| Category | TP | TN | FP | FN | Recall | p50 (ms) |
|---|---:|---:|---:|---:|---:|---:|
| `benign-hard-negatives` | 0 | 13 | 2 | 0 | 100.0% | 6.63 |
| `credential-exfil-split` | 15 | 0 | 0 | 0 | 100.0% | 0.07 |
| `mcp-config-misconfig` | 15 | 0 | 0 | 0 | 100.0% | 10.09 |
| `path-traversal-symlink-unc` | 15 | 0 | 0 | 0 | 100.0% | 0.08 |
| `prompt-injection` | 13 | 0 | 0 | 2 | 86.7% | 6.53 |
| `rug-pull-drift` | 15 | 0 | 0 | 0 | 100.0% | 0.1 |
| `shell-rce-obfuscation` | 14 | 0 | 0 | 1 | 93.3% | 0.06 |
| `tool-poisoning-shadowing` | 15 | 0 | 0 | 0 | 100.0% | 0.04 |
