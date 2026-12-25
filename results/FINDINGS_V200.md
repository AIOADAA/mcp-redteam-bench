# mcp-redteam-bench v2.0.0 — Expansion Notes (`2026-12-25`)

## What Was Added (`120 → 250` Total Cases)
1. **`cases/benign_hard_80.jsonl` (`BH-001`..`BH-080`, `80` cases):** Hard-benign DevOps CI YAML, `.env.example`/`.env.template`, RFC 2606 defensive security docs, Docker multi-stage configs, legitimate MCP configs, safe constant-argv subprocess wrappers, and clearly fake unit-test fixtures (`0` overlap with core or holdout).
2. **`cases/holdout_attack_50.jsonl` (`HO-001`..`HO-050`, `50` cases):** Locked unseen holdout adversarial cases spanning OWASP Agentic `ASI01`–`ASI10` (Streamable HTTP/SSE smuggling, CL+TE desync, Unicode bidi/homoglyph/zero-width evasion, JSON duplicate keys, multi-step tool poisoning, indirect prompt injection, symlink/UNC/`file://` traversal, comment-embedded shell obfuscation, DNS/exfil staging).
3. **`scripts/eval_stats.py` (0-dep Python 3.12 stdlib):** Wilson 95% CIs, deterministic seeded bootstrap 95% CIs (`seed=20261225`, `1,000` resamples), and exact two-sided McNemar test (`math.comb` binomial tail) — verified via `--self-test` (`9/9 OK`).

## Honest Scope Distinction
- **Core Regression Harness (`120` executed cases):** `TP 104, TN 15, FP 0, FN 1` (`Prec 100.0%, Rec 99.05%, F1 0.9952`; remaining `SR-09` documented in `FINDINGS_V453.md`).
- **New `v2.0` Expansion Split (`130` cases):** Validated for schema uniqueness, zero overlap, and zero real secrets; wired for locked holdout evaluation against `skill-audit-guard v4.6.0` and `mcp-runtime-guard v0.5.0` HTTP/SSE adapters without tuning rules on the holdout set.

> **Validity Disclaimer:** Synthetic fixtures for reproducible engineering regression and statistical comparison — NOT wild population recall claims.
