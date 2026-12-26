# Measured observations

This directory preserves two benchmark runs with the bundled 60 records. Python 3.12.16 and 3.13.5 produced byte-identical JSON for each run. The supplied archives are identified by SHA-256 in `input_archives.json`. No sibling package or scanner implementation is redistributed here.

## Installed sibling check

`siblings.json` requested all four default bindings and supplied the saved mcp-guard-action 1.0.0 checkout. The other three full distributions were absent. Each returned 60 SKIPPED_UNINSTALLED records and null metrics. The process correctly exited 3. No paired live comparison was available.

## Measured scopes

`bindings.json` requested one full sibling and three explicit standalone components. The process exited 0. Every unscored row in this run was unsupported and there were zero adapter errors.

| Origin | Binding | Scored | Unsupported | TP | FP | TN | FN |
|---|---|---:|---:|---:|---:|---:|---:|
| Live | mcp-guard-action 1.0.0 | 8 | 52 | 2 | 0 | 4 | 2 |
| Component | AAK 2.1.0 configuration pass | 4 | 56 | 1 | 0 | 2 | 1 |
| Component | SAG v4.6.0 AST and SR-09 passes | 24 | 36 | 0 | 0 | 12 | 12 |
| Component | MRG v0.5.0 transport reference | 6 | 54 | 1 | 0 | 3 | 2 |

The standalone SAG code came from the v4.6.0 archive. Its results say nothing conclusive about the full v4.7.0 scanner. The MRG reference checks transport content without the proxy's session logic. The standalone AAK result covers only the configuration pass. Component version labels above refer to source archives. JSON version fields remain null when a module supplies no version string. The short, deliberately challenging subsets differ by tool. Avoid comparing percentages across rows.

The unit tests contain isolated contract doubles. Those doubles contributed no rows to either report. The tests in `tests/test_evidence.py` check fixture identity, scoring arithmetic, uninstalled status and row fields against these saved observations.

## Reproduce

Extract each trusted scanner source into its own directory. Set `B` to the absolute parent of directories named mga, aak-config, sag-passes and mrg-stream. Run from the package root with no other scanner distributions installed.

```sh
python -B -m live_adapters --tool-root "mga=$B/mga" > siblings.json
# Exit 3 is expected in this environment.
python -B -m live_adapters \
  --tool mga --tool-root "mga=$B/mga" \
  --tool aak-config --tool-root "aak-config=$B/aak-config" \
  --tool sag-passes --tool-root "sag-passes=$B/sag-passes" \
  --tool mrg-stream --tool-root "mrg-stream=$B/mrg-stream" > bindings.json
```

Use a disposable extraction for generated outputs. Verify integrity before writing additional files. The source manifest intentionally rejects files added anywhere in the package tree.
