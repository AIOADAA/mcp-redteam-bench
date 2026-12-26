# Agent security bench 2.3

Measure offline scanner decisions on inert files, check only staged Git content, and compare decisions across two releases. The package, tests and wheel builder use Python 3.11+ standard-library modules only. The hook also requires a trusted Git executable. The four scanners are optional, independently maintained programs. Install the ones you plan to measure in the same trusted environment or supply a trusted checkout for each.

The [measured observations](evidence/README.md) describe the available live sibling, standalone passes, coverage and skipped records.

## Quick verification

Extract the archive into a fresh directory. Run the following commands there. The strict manifest includes every delivered file except the manifest itself. Run Python with `-B` to avoid adding bytecode files to that directory.

```sh
python -B verify_manifest.py
python -B -m unittest discover -s tests -v
python -B -m release_diff examples/before.json examples/after.json --out review
```

Open `review/diff.html` and use Print for a paper copy. The four fictional example units cover all transitions. Keep generated outputs outside the extraction or use a new extraction for another integrity check. The source tree also works directly with `python -B -m live_adapters` and `python -B -m precommit_kit`. Run the hook from the root of the target Git repository using an installed copy.

## Install without downloading anything

Use an environment outside the repository under review. With a Python environment that includes pip, run these commands from the package root.

```sh
python -m pip install --no-index --no-deps .
agent-sec-bench --help
agent-sec-hook --help
agent-sec-diff --help
```

The in-tree PEP 517 backend has no build requirements. An offline wheel can also be produced with `python -B -c "import wheel_backend as w; print(w.build_wheel('.'))"`. Use absolute or forward-relative input paths without parent traversal for the benchmark and release tools. Only the modules, corpus, hook definition and package metadata enter the wheel. Use the source archive for tests and examples. Use a separate environment for each release being compared.

## Run the raw benchmark

```sh
agent-sec-bench > benchmark.json
agent-sec-bench --tool mga --tool-root mga=/trusted/mcp-guard-action > drift.json
agent-sec-bench --tool sag --tool aak --include-stub > comparison.json
agent-sec-bench ./my_cases.jsonl --tool mrg --timeout 90 > runtime.json
```

The default corpus is the unmodified MIT-licensed `raw_e2e_bench/fixtures_e2e_60.jsonl` from the earlier research bundle. The copy at `live_adapters/data/fixtures_e2e_60.jsonl` contains 30 positive fixtures and 30 controls. Its SHA-256 is `17e807445ec4d94b902ad9f109951f4642982a7a53df03bc424dfd96653d5a3d`. The default loader checks this digest. The 310 separate historical cases are outside this benchmark.

Each UTF-8 JSONL record needs a unique identifier, a Boolean expected block bit and one or more virtual files. For example

```json
{"schema":"raw-artifact/v1","id":"demo-1","expected":false,"artifacts":[{"path":"mcp.json","kind":"file","body":"{\"mcpServers\":{}}"}]}
```

Additional context such as role, family, pair and topic stays out of the scanner input. Only paths, bodies and kinds enter the worker. A virtual symlink is never materialized. Relative paths use forward slashes. Inputs are limited to 10,000 records, 64 files per record, 4 MiB per file and 32 MiB per JSONL file. Keep IDs and report metadata public and free of credentials. Do not feed live credentials to research fixtures.

| Selector | Binding and measured scope |
|---|---|
| `sag` | skill-audit-guard's installed console entry or trusted project script, with a module main fallback. It scans a fresh private directory using JSON output. Protocol transcripts, virtual command arguments, locks and benchmark-specific settings are outside this static binding. |
| `mrg` | Requires mcp_runtime_guard. Uses a pure inspect_artifacts mapping when provided, or the Guard transport API in the module or its HTTP/SSE companion. The transport binding checks raw JSON, batches, paired sent/reply JSON and complete SSE events. Stateful roots, pins, pending messages, route matching and launch parsing need the pure policy interface. It never starts a proxy. |
| `aak` | Requires agent_audit_pro or agent_audit_kit. Calls loads_config and audit_configs from the integrated module or its aak_http_sse_auditor companion. Only recognized MCP config groups are eligible. This measures the configuration pass. |
| `mga` | Uses mcp_guard_action.init_lock and check_drift. Converts compact path-to-SHA maps into v1 lock data. For recognized MCP and skills files without a lock, it measures static policy with an identical temporary baseline. No historical drift claim is possible for those rows. |

Checkouts use `--tool-root selector=/absolute/path`. The directory must exist, be trusted, contain the appropriate modules at the root or under `src`, and have no symlink components. An explicit root restricts selected modules to that tree. The worker uses isolated Python, which excludes the current directory, user site and PYTHONPATH. Install into a virtual environment that the isolated interpreter can read. Unknown versions stay null. The adapter never assumes the target version from its name.

For stand-alone integration files, choose `--tool sag-passes` (ast_taint_analyzer and sr09_shell_comment_guard), `--tool aak-config` (aak_http_sse_auditor), or `--tool mrg-stream` (sse_http_proxy_ref). Give each its own matching tool root if needed. These runs appear only in `component`. Default full-tool selection never substitutes them for an absent sibling.

| Status | Meaning |
|---|---|
| SCORED | A completed, recognized decision. For finding-based scans, any recognized finding counts as a block in this benchmark. |
| SKIPPED_UNINSTALLED | The requested sibling was absent. |
| SKIPPED_UNSUPPORTED | The installed binding cannot represent the artifact or state. |
| ERROR | An installed interface was unusable, output was malformed, an exception occurred or the worker failed. A failed worker invalidates its batch. |

A missing tool has null confusion and metrics. Other summaries include all four status counts. An individual unscored row has a null decision. Exit 0 requires at least one measurement from every requested engine and no errors. Exit 3 indicates a requested engine had no measured units. Exit 2 signals bad input, errors or a rejected release export. Always inspect coverage, including when the exit code is zero. An explicitly requested always-allow stub appears only in `synthetic`.

### Extend the adapters

```python
from live_adapters.core import Decision, parse_cases
from live_adapters.runner import run_plugin

def bind_offline(policy, raw_jsonl):
    def inspect(files):
        blocked = policy({a.path: a.body for a in files})
        if blocked is NotImplemented:
            return Decision("SKIPPED_UNSUPPORTED")
        return Decision("SCORED", blocked)
    return run_plugin("local-policy", parse_cases(raw_jsonl), inspect)
```

Only register trusted, non-executing callables. This in-process extension point labels results `external`. For synthetic tests use `live_adapters.scoring.synthetic`. A custom MRG deployment may expose `inspect_artifacts(files)` on the trusted module, returning a strict Boolean block bit or `NotImplemented`. It receives a path-to-text map. Never evaluate, import or launch any supplied content.

### Interpret the statistics

TP means an expected block was blocked. FP means a control was blocked. TN and FN are the corresponding allows. Precision, recall, specificity, false-positive rate and accuracy each carry their own numerator, denominator, estimate and two-sided 95% Wilson score interval without continuity correction. Empty denominators yield null.

Paired comparisons align exact IDs, input hashes and labels within one origin. Only units scored by both engines enter the paired table. With b and c the counts correct only on the left or right, the two-sided exact McNemar probability is twice the lower binomial tail through min(b,c) for b+c fair trials, capped at one. The exact rational string is authoritative. The numeric approximation becomes null on underflow. No common units gives null, while nonempty perfect agreement gives one. The comparison tests correctness on the intersection, which can differ substantially from each tool's overall scope. The related controls are not independent field samples. Treat intervals and p-values as descriptive diagnostics.

## Staged-only hook

The root and `precommit_kit/` copies of `.pre-commit-hooks.yaml` are identical. They use a system-language hook that expects the installed CLI on PATH. The optional pre-commit framework is unnecessary when using the CLI directly. For an existing local pre-commit configuration use

```yaml
repos:
  - repo: local
    hooks:
      - id: agent-sec-hook
        name: Staged agent security checks
        entry: agent-sec-hook --fail-on high
        language: system
        pass_filenames: false
        always_run: true
        require_serial: true
        stages: [pre-commit]
```

```sh
agent-sec-hook --dry-run --format json
agent-sec-hook --tool mga --fail-on medium --format sarif
agent-sec-hook --tool aak --format text -- .cursor/mcp.json
```

Run at the repository root. No paths selects the entire staged diff. Explicit paths select an exact intersection. Use `--` before paths beginning with a dash. Wildcards, absolute paths, traversal, symlinks, reparse points and unsupported Git modes are rejected. The hook checks stage modes even when a link has been replaced in the working tree. It preflights sizes, reads unique blobs in a single batch by object ID, preserves partial staging and rechecks the index before returning. It never stages, rewrites or fixes a file. Renames are treated as removal plus addition.

* SAG receives staged UTF-8 source, scripts, documents, configuration, extensionless files and skill files. See `precommit_kit/cli.py` for the complete extension list.
* AAK receives recognized staged MCP configs together for cross-client checks. Config names include mcp.json, claude_desktop_config.json and mcp_config.json. See `live_adapters/bridges.py` for the complete set.
* MGA compares previous HEAD bytes of the same staged names with their staged bytes in a private directory. This includes deletions and additions, skills, recognized configs and mcp.lock.json. It never reads an unstaged repository lock. Use the upstream full drift check separately for repository-wide baseline governance. The wrapper rates IMDS and hardcoded-secret signals critical, additions, removals and modifications medium, and other known MGA policy signals high.

The cap is 2,000 staged changes, 4 MiB per eligible blob and 32 MiB total including required historical blobs. Selected non-text inputs in a text scope fail closed. Other files are counted out of scope. The dry run checks paths and prints a plan without loading scanner modules or reading blob contents. Reports contain fixed messages, opaque path references, normalized rule identifiers, severity and line numbers. They discard raw scanner output, excerpts, file names, exception details, URLs and configuration values. To locate a file locally, compute `precommit_kit.index.reference("relative/path")`. Tool-level findings can apply to a group of files. SARIF omits speculative source locations.

Exit 0 means the selected checks completed below threshold, nothing applied, or a dry run succeeded. Exit 1 means a finding met the inclusive threshold. Exit 2 means an applicable tool was unavailable, input was unsafe, or scanning was incomplete. Use `--fail-on low|medium|high|critical|none` (default high). The none setting still reports incomplete scans as errors. Use repeated `--tool` options to deliberately narrow the set.

## Release decision record

```sh
agent-sec-bench --tool mga --tool-root mga=/trusted/release-a --release > a.json
agent-sec-bench --tool mga --tool-root mga=/trusted/release-b --release > b.json
agent-sec-diff a.json b.json --out review-001
```

Check that each export succeeds before comparing. Only a single versioned live run with measurements and no errors or missing tools can be exported. Unsupported cases are excluded and total corpus size retained. The diff accepts the normalized schema illustrated by `examples/before.json`. A standalone scan producer can supply the same schema directly. Required fields are version, lowercase SHA-256 of the exact corpus bytes, and a nonempty units list. Each unit must have a unique id, a Boolean blocked value and a list of distinct rule identifiers. Supply tool, corpus_size and SHA-256 of each unit input for stronger checks.

Both sides need the same corpus digest, tool identity, corpus size, unit IDs and matching input hashes when used. Missing, extra, partial and duplicate units are rejected. The engine relies on producer-supplied digests. Preserve original inputs and verify them independently. Use public identifiers only. Per-unit rule additions and removals can overlap any transition. Newly allowed units deserve regression review and newly blocked units deserve false-positive review. No automatic release approval is implied.

The output directory must be new. It contains diff.md, a printable offline diff.html, diff.json and SHA256SUMS. Canonical JSON uses strict UTF-8, sorted object keys, compact separators and finite numbers. The two report hashes cover canonical input objects without a trailing newline. Output checksums cover actual bytes including the final newline. No timestamp or absolute path enters the comparison. The review sheet includes reviewer, date, decision and follow-up fields suitable for an Alpha-Omega Q1 2027 evidence packet. This is a project template with no implied endorsement.

## Trust boundaries

Use a trusted interpreter, Git installation, scanner roots and virtual environment. Keep tool roots separate from the repository being reviewed. Built-in workers receive no fixture-supplied entry point, use a temporary working directory and suppress scanner output. A Python audit hook denies ordinary socket and child-process calls inside each worker. This is defense in depth. It cannot contain malicious installed Python code, arbitrary native extensions or a hostile host. Use OS isolation for untrusted tools. Protect temporary storage and keep it outside the repository. A checksum detects changes only with a trusted reference. Verify the archive hash before extraction.

MIT license, copyright 2026 Dohyeon Kim / AIOADAA.
