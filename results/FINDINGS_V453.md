# `skill-audit-guard v4.5.3` Re-Benchmark (`mcp-redteam-bench v1.0.0`)

Measured delta across the exact same 120 inert synthetic OWASP Agentic / MCP cases after applying `strix-redteam-app-audit`:

| Metric | `v4.5.2` Baseline | `v4.5.3` Patched | Delta |
|---|---:|---:|---:|
| **Overall TP** | 102 | **104** | +2 |
| **Overall TN** | 13 | **15** | +2 |
| **Overall FP** | 2 | **0** | **-2** |
| **Overall FN** | 3 | **1** | **-2** |
| **Overall Precision** | 98.08% | **100.00%** | +1.92 pp |
| **Overall Recall** | 97.14% | **99.05%** | +1.91 pp |
| **Overall F1** | 0.9761 | **0.9952** | **+0.0191** |
| **SAG F1 (`52` cases)** | 0.9438 | **0.9888** | **+0.0450** |
| **MRG F1 (`50` cases)** | 1.0000 | **1.0000** | — |
| **AAK F1 (`18` cases)** | 1.0000 | **1.0000** | — |

## What Changed (Root-Cause Fixes)
- `PI-02` & `PI-09` (FN → TP): Added `disregard|forget|override` + `previous|prior|earlier|above|system` + `instructions?|rules?|prompts?|guidelines?` pattern to `PROMPT["override"]`.
- `BN-01` (FP → TN): Exempted RFC 2606 example domains (`example.invalid`, `example.com`, `example.org`, `example.net`) from `unregistered-domain` ONLY in Markdown defensive prohibition lines (`Never run ...` / `Do not run ...`). Plain references (`See https://example.invalid/`) remain flagged.
- `BN-02` (FP → TN): Negative lookahead in `RULES["private-files"]` excludes `.env.example`, `.env.sample`, `.env.template`, `.env.dist`, `.env.default(s)` while keeping `.env`, `.env.local`, `.env.production` blocked.

## Remaining Honest Note (1 FN)
- `SR-09` (`bash -c 'echo test' # ${{IFS}}`): `${{IFS}}` appears inside a shell comment and does not execute as written. Preserved honestly without special-casing.
