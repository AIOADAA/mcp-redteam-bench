"""Run the packaged fixtures or a compatible JSONL corpus."""
import sys
from pathlib import Path

from .core import (Parser, TOOLS, TOOL_NAMES, canonical, digest, parse_cases, read_bytes,
                   tool_roots)
from .runner import benchmark, release_report, run_live
from .scoring import synthetic

DEFAULT = Path(__file__).with_name("data") / "fixtures_e2e_60.jsonl"
EXPECTED = "17e807445ec4d94b902ad9f109951f4642982a7a53df03bc424dfd96653d5a3d"


def main(argv=None):
    p = Parser(description=__doc__, allow_abbrev=False)
    p.add_argument("corpus", nargs="?", type=Path, default=DEFAULT)
    p.add_argument("--tool", action="append", choices=TOOLS)
    p.add_argument("--tool-root", action="append", default=[], metavar="TOOL=/trusted/repo")
    p.add_argument("--include-stub", action="store_true", help="separate always-allow baseline")
    p.add_argument("--release", action="store_true", help="emit one live release input on stdout")
    p.add_argument("--timeout", type=int, default=60)
    args = p.parse_args(argv)
    try:
        selected = args.tool or list(TOOL_NAMES)
        roots = tool_roots(args.tool_root, selected)
        raw = read_bytes(args.corpus)
        sha = digest(raw)
        if args.corpus == DEFAULT and sha != EXPECTED:
            raise ValueError("bundled dataset changed")
        cases = parse_cases(raw)
        runs = [run_live(t, cases, root=roots.get(t), timeout=args.timeout) for t in selected]
        if args.include_stub:
            runs.append(synthetic("always-allow", cases, lambda files: False))
        if args.release:
            if len(runs) != 1:
                raise ValueError("select one tool")
            result = release_report(runs[0], sha)
        else:
            result = benchmark(runs, sha)
        sys.stdout.buffer.write(canonical(result) + b"\n")
        if any(d.status == "ERROR" for r in runs for d in r.decisions):
            return 2
        return 3 if any(not r.measured() for r in runs if r.origin != "synthetic") else 0
    except (OSError, TypeError, ValueError, RecursionError):
        print("Invalid corpus, binding or release evidence.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
