"""Evaluate two offline adapters, with no fixture execution or dynamic plugins."""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from raw_e2e_bench.adapters import Adapter, Inputs, literal, structural
from raw_e2e_bench.corpus import (
    FAMILIES, Case, dump, load_verified, read_regular, sha, strict_json, validate,
)
from raw_e2e_bench.metrics import paired, strict_pairs, summarize

BUILTINS = {"literal": literal, "structural": structural}


def resolve(source: str, cases: tuple[Case, ...]) -> tuple[str, Adapter]:
    """Data-only integration for recorded, fully aligned external decisions."""
    if source in BUILTINS:
        return source, BUILTINS[source]
    record = strict_json(read_regular(Path(source)))
    if (type(record) is not dict or set(record) != {"schema", "name", "decisions"}
            or record["schema"] != "raw-decisions/v1"):
        raise ValueError("invalid decision object")
    decisions, name = record["decisions"], record["name"]
    if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9._-]{0,63}", name)
            or name in BUILTINS):
        raise ValueError("invalid external adapter name")
    if (type(decisions) is not dict or set(decisions) != {r.input_sha256 for r in cases}
            or any(type(v) is not bool for v in decisions.values())):
        raise ValueError("decisions must cover every unique input exactly once")

    def replay(files: Inputs) -> bool:
        key = sha(dump([asdict(f) for f in files]).encode())
        return decisions[key]

    return name, replay


def predict(adapter: Adapter, rows: tuple[Case, ...]) -> list[bool]:
    # Hide adjacent pair order from stateful adapters, then restore canonical order.
    results = [False] * len(rows)
    for index, case in sorted(enumerate(rows), key=lambda item: item[1].input_sha256):
        # Pass fresh immutable values. A plugin never gets a row or expected label.
        files = tuple(type(f)(f.path, f.body, f.kind) for f in case.artifacts)
        try:
            decision = adapter(files)
        except Exception:
            raise ValueError("adapter failed on " + case.id) from None
        if type(decision) is not bool:
            raise ValueError("adapter must return bool on " + case.id)
        results[index] = decision
    return results


def compare(rows: tuple[Case, ...], left: Adapter, right: Adapter,
            names: tuple[str, str] = ("left", "right")) -> dict:
    validate(rows)
    if (len(names) != 2 or names[0] == names[1] or any(
            not isinstance(n, str) or not re.fullmatch("[A-Za-z][A-Za-z0-9._-]{0,63}", n)
            for n in names)):
        raise ValueError("two distinct adapter names are required")
    expected = [r.expected for r in rows]
    a, b = predict(left, rows), predict(right, rows)
    ac = [x == y for x, y in zip(expected, a, strict=True)]
    bc = [x == y for x, y in zip(expected, b, strict=True)]
    cases = [{"id": r.id, "topic": r.topic, "family": r.family, "sha256": r.input_sha256,
              "expected": r.expected, "left": x, "right": y}
             for r, x, y in zip(rows, a, b, strict=True)]
    families = {}
    for family in FAMILIES:
        sel = [i for i, r in enumerate(rows) if r.family == family]
        families[family] = {"n": len(sel), "left_correct": sum(ac[i] for i in sel),
                            "right_correct": sum(bc[i] for i in sel)}
    return {"schema": "raw-report/v1", "left": names[0], "right": names[1],
            "cases": cases, "families": families, "case_count": len(rows),
            "pair_count": len(rows)//2, "left_metrics": summarize(expected, a),
            "right_metrics": summarize(expected, b),
            "mcnemar_cases": paired(ac, bc),
            "mcnemar_pairs": paired(strict_pairs(ac), strict_pairs(bc))}


def run(left: str = "literal", right: str = "structural") -> dict:
    rows = load_verified()
    lname, a = resolve(left, rows)
    rname, b = resolve(right, rows)
    return compare(rows, a, b, (lname, rname))


def report_bytes(result: dict) -> bytes:
    return (json.dumps(result, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def summary(result: dict) -> str:
    lines = [f"{'adapter':<20} {'TP':>3} {'FP':>3} {'TN':>3} {'FN':>3}    cases    pairs"]
    for side in ("left", "right"):
        m = result[side + "_metrics"]
        lines.append(f"{result[side]:<20} {m['tp']:3} {m['fp']:3} {m['tn']:3} {m['fn']:3}  "
                     f"{m['accuracy']['k']:3}/{result['case_count']}   "
                     f"{m['pair_success']['k']:3}/{result['pair_count']}")
    for unit in ("pairs", "cases"):
        d = result["mcnemar_" + unit]
        lines.append(f"McNemar ({unit})  b={d['left_only']} c={d['right_only']} "
                     f"two-sided p={d['p_exact']}")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    ap.add_argument("--left", default="literal", help="builtin name or decision JSON file")
    ap.add_argument("--right", default="structural", help="builtin name or decision JSON file")
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--summary", action="store_true")
    group.add_argument("--verify-fixtures", action="store_true")
    group.add_argument("--inputs", action="store_true", help="export unlabeled, hash-sorted JSONL")
    args = ap.parse_args(argv)
    try:
        if args.verify_fixtures or args.inputs:
            rows = load_verified()
            if args.inputs:
                for r in sorted(rows, key=lambda row: row.input_sha256):
                    print(dump({"sha256": r.input_sha256, "artifacts": [asdict(f) for f in r.artifacts]}))
            else:
                print(f"PASS  {len(rows)} verified raw cases, {len(rows)//2} pairs")
            return 0
        report = run(args.left, args.right)
        if args.summary:
            print(summary(report))
        else:
            sys.stdout.buffer.write(report_bytes(report))
        return 0
    except (ValueError, TypeError, SyntaxError, OSError, OverflowError) as exc:
        print(f"Evaluation failed ({type(exc).__name__}). Check fixtures and adapter inputs.",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
