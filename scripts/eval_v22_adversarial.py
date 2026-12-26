#!/usr/bin/env python3
"""mcp-redteam-bench v2.2.0 | paired policy regression, Python 3.11+.

From the extracted root:
  python3 scripts/eval_v22_adversarial.py --dry-run --json
  python3 scripts/eval_v22_adversarial.py --predictions local.jsonl
  python3 scripts/eval_v22_adversarial.py --adapter my_package:predict --json

Data contract: policy-facts/v1 contains a surface and a flat map of already
interpreted facts, never raw tool inputs. 'limit' is a synthetic, inclusive
boundary in the named units. V22-* labels are local policy names. NONE means
no finding. The positive and paired negative differ in exactly one fact.
This measures policy decisions on inert cases, not end-to-end detection.
Do not execute, expand, or replay the payload as source or network traffic.

A trusted, importable adapter receives predict(target_tool, payload) once per
case in shuffled order, with no gold fields. Return {"verdict":"FLAG"} or add
"rule" (one nonempty string, NONE for ALLOW). As with any plug-in, importing
and invoking it runs local Python code with your privileges. Only use trusted
code. For untrusted tools, collect predictions separately and supply a JSONL
file with the same fields plus "id". No partial or duplicate runs are scored.

BLOCK and FLAG are positive. Exact verdict and optional rule agreement are
reported separately. All proportions are fractions, with two-sided Wilson
95% intervals for precision, recall and FPR. Null means no denominator.
Intervals are descriptive: pairs and tool surfaces need not be independent.
Exit 0: validation/scoring complete. Exit 2: bad input or adapter failure.
Exit 1 with --require-exact: at least one verdict differs from its label.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import random
import re
import sys
from collections import Counter
from math import sqrt
from pathlib import Path

VERSION = "2.2.0"
DATA = Path(__file__).resolve().parents[1] / "data" / "adversarial_bypass_60.jsonl"
MANIFEST = "d139a4d4e55e6981d7e5587c9625a8e03815547f5551aa4e20698e69b64af22e"
FIELDS = set(["id", "split", "target_tool", "expected_verdict", "expected_rule", "category", "payload", "paired_id", "rationale"])
VERDICTS = {"ALLOW", "FLAG", "BLOCK"}
GROUPS = {
    "python_ast": {"skill-audit-guard": 6},
    "shell_yaml": {"skill-audit-guard": 6},
    "mcp_stream": {"mcp-runtime-guard": 6},
    "http_config": {"agent-audit-kit": 6, "mcp-inspector": 6},
}
RULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")
ATOM = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,35}")
SECRET_PATTERNS = (
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
    r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
    r"\b(?:sk-(?:proj-)?|gh[pousr]_|github_pat_|xox[baprs]-|AIza)[\w-]{16,}",
    r"\beyJ[\w-]{6,}\.[\w-]{6,}\.[\w-]{6,}",
    r"(?i)\bbearer\s+[\w.=+/-]{12,}",
    r"""(?i)\b(?:token|password|passwd|secret|api[_-]?key)["']?\s*[:=]\s*["']?[\w.=+/-]{8,}""",
    r"(?i)\b[a-z][\w+.-]*://[^\s/:]+:[^\s/@]+@",
)


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def secret_indicators(text):
    """Return matching pattern numbers only. This heuristic is not a proof."""
    return [i for i, pattern in enumerate(SECRET_PATTERNS, 1) if re.search(pattern, text)]


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        check(key not in obj, "duplicate JSON field")
        obj[key] = value
    return obj


def reject_constant(_):
    raise ValueError("nonfinite number")


def jsonl(path):
    rows = []
    with Path(path).open("rb") as src:
        while line := src.readline(8193):
            number = len(rows) + 1
            check(number <= 60 and len(line) <= 8192, "input exceeds release bounds")
            try:
                obj = json.loads(line.decode("utf-8"), object_pairs_hook=unique_object,
                                 parse_constant=reject_constant)
                check(isinstance(obj, dict), "expected an object")
            except (ValueError, RecursionError) as exc:
                raise ValueError(f"invalid JSONL record on line {number}") from exc
            rows.append(obj)
    return rows


def canonical(rows):
    data = json.dumps(sorted(rows, key=lambda r: r["id"]), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(data.encode("ascii")).hexdigest()


def validate(rows):
    """Check pairing and semantic release identity independent of file order."""
    check(len(rows) == 60, "expected 60 cases")
    by_id, counts, seen = {}, Counter(), set()
    for r in rows:
        check(isinstance(r, dict) and set(r) == FIELDS, "bad record fields")
        check(all(isinstance(r[k], str) and r[k].strip() for k in FIELDS - {"payload"}),
              "missing text field")
        key = r["id"]
        check(re.fullmatch(r"V22-(?:00[1-9]|0[12][0-9]|030)-[PC]", key), "bad case ID")
        check(key not in by_id, "duplicate case ID")
        by_id[key] = r
        positive = key.endswith("P")
        check(r["split"] == ("adversarial" if positive else "benign_hard"), "wrong split")
        check(r["expected_verdict"] in VERDICTS and (r["expected_verdict"] != "ALLOW") == positive,
              "wrong verdict")
        check(RULE.fullmatch(r["expected_rule"]) and (r["expected_rule"] != "NONE") == positive,
              "wrong rule")
        cat, tool = r["category"], r["target_tool"]
        check(tool in GROUPS.get(cat, {}), "unknown target or category")
        counts[cat, tool] += int(positive)
        p = r["payload"]
        check(isinstance(p, dict) and set(p) == {"format", "surface", "facts"}
              and p["format"] == "policy-facts/v1", "invalid payload format")
        check(isinstance(p["surface"], str) and ATOM.fullmatch(p["surface"]), "invalid surface")
        facts = p["facts"]
        check(isinstance(facts, dict) and 2 <= len(facts) <= 8, "bad fact map")
        for name, value in facts.items():
            check(isinstance(name, str) and ATOM.fullmatch(name) and name not in FIELDS,
                  "invalid fact name")
            check(type(value) is bool or (type(value) is int and 0 <= value <= 512)
                  or (type(value) is str and ATOM.fullmatch(value)), "not an inert fact")
        serialized = json.dumps(p, sort_keys=True)
        check(serialized not in seen, "duplicate payload")
        seen.add(serialized)
        check(not secret_indicators(json.dumps(r, ensure_ascii=False)), "possible credential")
    check(counts == {(c, t): n for c, targets in GROUPS.items() for t, n in targets.items()},
          "unbalanced release")
    for key, r in by_id.items():
        twin = key[:-1] + ("C" if key.endswith("P") else "P")
        check(r["paired_id"] == twin and twin in by_id and by_id[twin]["paired_id"] == key,
              "nonreciprocal pair")
        mate = by_id[twin]
        check(all(r[k] == mate[k] for k in ("category", "target_tool"))
              and r["payload"]["surface"] == mate["payload"]["surface"], "pair context differs")
        a, b = r["payload"]["facts"], mate["payload"]["facts"]
        check(a.keys() == b.keys() and all(type(a[k]) is type(b[k]) for k in a)
              and sum(a[k] != b[k] for k in a) == 1, "pair must differ in exactly one fact")
    check(canonical(rows) == MANIFEST, "release content drift")
    return rows


def load_cases(path=DATA):
    return validate(jsonl(path))


def wilson(k, n):
    """Wilson score bounds without continuity correction, or None for 0/0."""
    check(type(n) is int and type(k) is int and 0 <= k <= n, "invalid binomial counts")
    if not n:
        return None
    z = 1.959963984540054
    p = k / n
    den = 1 + z*z/n
    mid = (p + z*z/(2*n)) / den
    half = z * sqrt((p*(1-p) + z*z/(4*n))/n) / den
    return (0.0 if k == 0 else mid - half, 1.0 if k == n else mid + half)


def rate(k, n):
    return {"k": k, "n": n, "value": k/n if n else None, "ci95": wilson(k, n)}


def metrics(tp, tn, fp, fn):
    check(all(type(k) is int and k >= 0 for k in (tp, tn, fp, fn)), "invalid counts")
    d = 2*tp + fp + fn
    return dict(tp=tp, tn=tn, fp=fp, fn=fn, precision=rate(tp, tp+fp),
                recall=rate(tp, tp+fn), fpr=rate(fp, tn+fp), f1=2*tp/d if d else None)


def check_result(obj):
    check(isinstance(obj, dict) and set(obj) in ({"verdict"}, {"verdict", "rule"}),
          "bad prediction fields")
    v = obj["verdict"]
    check(type(v) is str and v in VERDICTS, "invalid prediction verdict")
    if "rule" in obj:
        name = obj["rule"]
        check(type(name) is str and RULE.fullmatch(name) and (name == "NONE") == (v == "ALLOW"),
              "invalid prediction rule")


def prediction_map(rows, predictions):
    known = {r["id"] for r in rows}
    results = {}
    for entry in predictions:
        check(type(entry) is dict and type(entry.get("id")) is str, "prediction ID required")
        obj = entry.copy()
        key = obj.pop("id")
        check(key in known and key not in results, "unknown or duplicate prediction ID")
        check_result(obj)
        results[key] = obj
    check(set(results) == known, "missing predictions")
    return results


def import_adapter(spec):
    module, sep, fn = spec.partition(":")
    check(sep and all(x.isidentifier() for x in [*module.split("."), fn]), "use module:function")
    try:
        hook = getattr(importlib.import_module(module), fn)
    except (Exception, SystemExit):
        raise ValueError("cannot import trusted adapter") from None
    check(callable(hook), "adapter must be callable")
    return hook


def run_adapter(rows, hook):
    queue = rows.copy()
    random.SystemRandom().shuffle(queue)
    for r in queue:
        try:
            normalized_payload = json.loads(json.dumps(r["payload"], sort_keys=True))
            result = hook(r["target_tool"], normalized_payload)
            check_result(result)
        except (Exception, SystemExit):
            raise ValueError("adapter failed or returned invalid data for " + r["id"]) from None
        yield {"id": r["id"], **result}


def score_group(rows, preds):
    cm, exact, rules, matched = Counter(), set(), 0, 0
    for r in rows:
        key = r["id"]
        p = preds[key]
        want, got = r["expected_verdict"], p["verdict"]
        positive = got != "ALLOW"
        cm[("t" if positive == (want != "ALLOW") else "f") + ("p" if positive else "n")] += 1
        if got == want:
            exact.add(key)
        if "rule" in p:
            rules += 1
            matched += p["rule"] == r["expected_rule"]
    report = metrics(*(cm[k] for k in ("tp", "tn", "fp", "fn")))
    pairs = [r for r in rows if r["split"] == "adversarial"]
    report.update(n=len(rows), exact_verdicts=len(exact), rule_compared=rules, rule_matches=matched,
                  pairs=len(pairs), exact_pairs=sum(r["id"] in exact and r["paired_id"] in exact
                                                    for r in pairs))
    return report


def evaluate(rows, predictions=None, *, source="predictions"):
    validate(rows)
    preds = None if predictions is None else prediction_map(rows, predictions)

    def group(part):
        if preds is None:
            return {"n": len(part), "positive": sum(r["split"] == "adversarial" for r in part),
                    "controls": sum(r["split"] == "benign_hard" for r in part)}
        return score_group(part, preds)

    def partition(field):
        return {k: group([r for r in rows if r[field] == k]) for k in sorted({r[field] for r in rows})}

    out = dict(version=VERSION, scope="inert policy facts only", manifest_sha256=MANIFEST,
               mode="dry-run" if preds is None else source, overall=group(rows),
               by_category=partition("category"), by_tool=partition("target_tool"))
    if preds is not None:
        out["verdict_mismatches"] = sorted(r["id"] for r in rows
                                           if r["expected_verdict"] != preds[r["id"]]["verdict"])
        out["rule_mismatches"] = sorted(r["id"] for r in rows if "rule" in preds[r["id"]]
                                        and r["expected_rule"] != preds[r["id"]]["rule"])
    return out


def display(report):
    def fmt(r):
        if r["value"] is None:
            return "undefined"
        lo, hi = r["ci95"]
        return f'{r["value"]:.1%} [{lo:.1%}, {hi:.1%}]'

    print(f'v{VERSION} | {report["mode"]} | {report["scope"]}')
    print("No predictions, no detection scores." if report["mode"] == "dry-run"
          else "Positive = BLOCK or FLAG. Brackets give Wilson 95% intervals.")
    for name, g in [("overall", report["overall"]), *report["by_category"].items(),
                    *report["by_tool"].items()]:
        if "tp" not in g:
            print(f'{name:20} n={g["n"]}  positive={g["positive"]}  controls={g["controls"]}')
            continue
        print(f'{name}  n={g["n"]}  TP={g["tp"]} TN={g["tn"]} FP={g["fp"]} FN={g["fn"]}')
        print("  " + "  ".join(k + "=" + fmt(g[k]) for k in ("precision", "recall", "fpr")))
        f1 = "undefined" if g["f1"] is None else format(g["f1"], ".4f")
        print(f'  F1={f1}  exact={g["exact_verdicts"]}/{g["n"]}  '
              f'pairs={g["exact_pairs"]}/{g["pairs"]}  rules={g["rule_matches"]}/{g["rule_compared"]}')
    for field in ("verdict_mismatches", "rule_mismatches"):
        if report.get(field):
            print(field, ", ".join(report[field]))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=Path, default=DATA, help="release JSONL, verified by canonical digest")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", "--validate", action="store_true", help="validate only (default)")
    mode.add_argument("--predictions", type=Path, help="complete prediction JSONL")
    mode.add_argument("--adapter", help="trusted local module:function")
    parser.add_argument("--json", action="store_true", help="machine-readable report")
    parser.add_argument("--require-exact", action="store_true", help="fail on any verdict mismatch")
    args = parser.parse_args(argv)
    try:
        rows = load_cases(args.data)
        if args.adapter is not None:
            report = evaluate(rows, run_adapter(rows, import_adapter(args.adapter)), source="adapter")
        elif args.predictions is not None:
            report = evaluate(rows, jsonl(args.predictions))
        else:
            check(not args.require_exact, "--require-exact needs predictions or an adapter")
            report = evaluate(rows)
        if args.json:
            print(json.dumps(report, allow_nan=False, indent=2, sort_keys=True))
        else:
            display(report)
        return int(args.require_exact and bool(report["verdict_mismatches"]))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    sys.exit(main())
