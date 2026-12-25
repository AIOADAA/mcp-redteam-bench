#!/usr/bin/env python3
"""Paired binary benchmark evaluation. Python 3.12, standard library only.

python eval_stats.py --before a.json --after b.json --seed 20261225
python eval_stats.py --self-test
python eval_stats.py --validate-corpora
Input example: {"case-1": {"expected": "BLOCK", "predicted": "ALLOW"}}

BLOCK is positive. Match by case ID, reject incomplete pairs or label drift.
Rows are assumed independent, with pairing *between* runs. Correlated variants
may require a cluster bootstrap. These intervals describe the sampled mix.
Zero denominators give score 0, Wilson bounds [0,1] and defined=false.
Bootstrap scores use the same convention, even in single-class replicates.
F1 is a monotone transform of Jaccard J=TP/(TP+FP+FN). Condition on the
union size, take Wilson bounds for J, then map both through 2J/(1+J).
This avoids treating two copies of each TP as independent observations.
"""
import argparse
import json
import math
import random
import sys
import unittest
from pathlib import Path

Z = 1.959963984540054
SEED = 20261225
RESAMPLES = 1000
LABELS = ("ALLOW", "BLOCK")
METRICS = ("precision", "recall", "f1", "accuracy")


def _unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate JSON key")
        out[key] = value
    return out


def validate(run):
    if type(run) is not dict:
        raise ValueError("run must be a JSON object")
    for case, record in run.items():
        if type(case) is not str or not case.strip():
            raise ValueError("invalid case ID")
        if type(record) is not dict or set(record) != {"expected", "predicted"}:
            raise ValueError(f"invalid record for {case!r}")
        if any(v not in LABELS for v in record.values()):
            raise ValueError(f"invalid verdict for {case!r}")
    return run


def load_run(path):
    return validate(json.loads(Path(path).read_text(encoding="utf-8"),
                               object_pairs_hook=_unique))


def wilson(k, n):
    """Two-sided Wilson score interval without continuity correction."""
    if type(k) is not int or type(n) is not int or not 0 <= k <= n:
        raise ValueError("require integer 0 <= k <= n")
    if n == 0:
        return [0.0, 1.0]
    p = k / n
    z2 = Z * Z
    divisor = 1 + z2 / n
    center = (p + z2 / (2 * n)) / divisor
    half = Z * math.sqrt((p * (1 - p) + z2 / (4 * n)) / n) / divisor
    return [0.0 if not k else max(0.0, center - half),
            1.0 if k == n else min(1.0, center + half)]


def mcnemar_exact(b, c):
    """Double the smaller inclusive tail, capped at one. No approximation."""
    if any(type(i) is not int or i < 0 for i in (b, c)):
        raise ValueError("invalid discordant counts")
    n = b + c
    if abs(b - c) <= 1:
        return 1.0
    tail = sum(math.comb(n, i) for i in range(min(b, c) + 1))
    return min(1.0, (2 * tail) / (1 << n))


def _counts(rows, run):
    # Rows hold (truth, before, after) as booleans.
    tp = fp = fn = tn = 0
    for row in rows:
        if row[0]:
            if row[run]:
                tp += 1
            else:
                fn += 1
        elif row[run]:
            fp += 1
        else:
            tn += 1
    return tp, fp, fn, tn


def _fractions(tp, fp, fn, tn):
    return ((tp, tp + fp), (tp, tp + fn), (2 * tp, 2 * tp + fp + fn),
            (tp + tn, tp + fp + fn + tn))


def _scores(counts):
    return tuple(k / n if n else 0.0 for k, n in _fractions(*counts))


def _summary(counts):
    tp, fp, fn, tn = counts
    metrics = {}
    for key, score, (k, n) in zip(METRICS, _scores(counts), _fractions(*counts)):
        if key == "f1":
            ci = [2 * j / (1 + j) for j in wilson(tp, tp + fp + fn)]
        else:
            ci = wilson(k, n)
        metrics[key] = {"estimate": score, "defined": bool(n), "wilson95": ci}
    return {"confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn}, "metrics": metrics}


def _quantile(ordered, q):
    # Linear interpolation between order statistics (type 7).
    index = (len(ordered) - 1) * q
    low = math.floor(index)
    return ordered[low] + (index - low) * (ordered[math.ceil(index)] - ordered[low])


def _bootstrap(rows, seed):
    rng = random.Random(seed)
    n = len(rows)
    draws = {side: {k: [] for k in METRICS} for side in ("before", "after", "delta")}
    for _ in range(RESAMPLES):
        sample = [rows[rng.randrange(n)] for _ in range(n)]
        first = _scores(_counts(sample, 1))
        second = _scores(_counts(sample, 2))
        for key, a, b in zip(METRICS, first, second):
            draws["before"][key].append(a)
            draws["after"][key].append(b)
            draws["delta"][key].append(b - a)
    for group in draws.values():
        for key, series in group.items():
            series.sort()
            group[key] = [_quantile(series, q) for q in (0.025, 0.975)]
    return draws


def compare(before, after, seed=SEED):
    """Return a JSON-serializable report. Positive delta means improvement."""
    validate(before)
    validate(after)
    if before.keys() != after.keys():
        raise ValueError("case ID sets differ")
    if type(seed) is not int:
        raise ValueError("seed must be an integer")
    rows = []
    for key in sorted(before):
        a, d = before[key], after[key]
        if a["expected"] != d["expected"]:
            raise ValueError(f"expected verdict changed for {key!r}")
        rows.append((a["expected"] == "BLOCK", a["predicted"] == "BLOCK",
                     d["predicted"] == "BLOCK"))
    b = sum(x == y and x != z for x, y, z in rows)
    c = sum(x != y and x == z for x, y, z in rows)
    result = {
        "n": len(rows), "positive": "BLOCK",
        "bootstrap": {"seed": seed, "resamples": RESAMPLES,
                      "method": "paired case percentile, linear interpolation"},
        "wilson": {"z": Z, "f1": "Wilson on Jaccard, transformed by 2J/(1+J)"},
        "undefined_score": 0.0,
        "before": _summary(_counts(rows, 1)),
        "after": _summary(_counts(rows, 2)),
        "delta": {},
        "mcnemar": {"b_before_only_correct": b, "c_after_only_correct": c,
                    "p_two_sided": mcnemar_exact(b, c)},
    }
    bootstrap = _bootstrap(rows, seed)
    for key in METRICS:
        old, new = (result[side]["metrics"][key] for side in ("before", "after"))
        old["bootstrap95"] = bootstrap["before"][key]
        new["bootstrap95"] = bootstrap["after"][key]
        result["delta"][key] = {"estimate": new["estimate"] - old["estimate"],
                                "defined": old["defined"] and new["defined"],
                                "bootstrap95": bootstrap["delta"][key]}
    return result


def validate_corpora(directory):
    """Check both UTF-8 files without executing, tuning on or scoring any payload.

    ASI codes are primary scenario annotations based on the OWASP Top 10
    for Agentic Applications 2026. They do not certify tool coverage.
    https://genai.owasp.org/top-10-for-agentic-applications-2026/

    Treat each payload as opaque data. Some inner JSON objects intentionally
    have duplicate fields. Preserve their original text in scanner adapters.
    Multi-step and virtual filesystem records describe offline scenarios.
    Do not pass labels, IDs, attack families or rationales into the detectors.
    This validator can establish uniqueness within these files only.
    """
    import unicodedata
    from collections import Counter
    tools = {"skill-audit-guard", "mcp-runtime-guard", "agent-audit-kit"}
    categories = {f"ASI{i:02}" for i in range(1, 11)}
    common = {"id", "target_tool", "owasp_category", "expected_verdict", "payload", "rationale"}
    ids, payloads, folded = set(), set(), set()
    result = {}
    specs = [("benign_hard_80.jsonl", "BH", 80, "ALLOW", "difficulty"),
             ("holdout_attack_50.jsonl", "HO", 50, "BLOCK", "attack_family")]
    for name, prefix, count, label, extra in specs:
        lines = (Path(directory) / name).read_text(encoding="utf-8").splitlines()
        if len(lines) != count:
            raise ValueError(f"{name} must contain {count} rows")
        distribution = Counter()
        matrix = {category: Counter() for category in sorted(categories)}
        families = set()
        for i, line in enumerate(lines, 1):
            case = f"{prefix}-{i:03}"
            row = json.loads(line, object_pairs_hook=_unique)
            if (type(row) is not dict or set(row) != common | {extra}
                    or any(type(v) is not str or not v.strip() for v in row.values())):
                raise ValueError(f"{case} invalid schema")
            if row["id"] != case or case in ids or row["expected_verdict"] != label:
                raise ValueError(f"{case} invalid ID or label")
            tool = row["target_tool"]
            category = row["owasp_category"]
            if tool not in tools or category not in categories:
                raise ValueError(f"{case} invalid tool or category")
            if prefix == "BH" and row[extra] != "hard":
                raise ValueError(f"{case} invalid difficulty")
            if prefix == "HO":
                families.add(row[extra])
            text = row["payload"]
            normalized = " ".join(unicodedata.normalize("NFKC", text).casefold().split())
            if len(text.splitlines()) < 3 or len(text.strip()) < 80:
                raise ValueError(f"{case} insufficient payload")
            if text in payloads or normalized in folded:
                raise ValueError(f"{case} reused payload")
            if "\n" in row["rationale"] or len(row["rationale"]) > 220:
                raise ValueError(f"{case} invalid rationale")
            ids.add(case)
            payloads.add(text)
            folded.add(normalized)
            distribution[tool] += 1
            matrix[category][tool] += 1
        if set(distribution) != tools or max(distribution.values()) - min(distribution.values()) > 1:
            raise ValueError(f"{name} unbalanced tool distribution")
        for category, counts in matrix.items():
            if set(counts) != tools or sum(counts.values()) != count // 10:
                raise ValueError(f"{name} missing coverage for {category}")
        result[name] = {"rows": count, "by_tool": dict(distribution),
                        "by_category": {k: sum(v.values()) for k, v in matrix.items()},
                        "by_category_and_tool": matrix}
        if families:
            result[name]["distinct_families"] = len(families)
    result.update(unique_ids=len(ids), unique_payloads=len(payloads),
                  unique_normalized_payloads=len(folded))
    return result



class FormulaTests(unittest.TestCase):
    def pair(self):
        truth = "11110000"
        def run(bits):
            return {str(i): {"expected": LABELS[int(t)], "predicted": LABELS[int(p)]}
                    for i, (t, p) in enumerate(zip(truth, bits))}
        return run("11001000"), run("11110001")

    def test_confusion_and_metrics(self):
        report = compare(*self.pair())
        self.assertEqual(report["before"]["confusion"], {"tp": 2, "fp": 1, "fn": 2, "tn": 3})
        for name, answers in (("before", [2/3, 1/2, 4/7, 5/8]),
                              ("after", [4/5, 1, 8/9, 7/8])):
            for key, ans in zip(METRICS, answers):
                self.assertAlmostEqual(report[name]["metrics"][key]["estimate"], ans)
        self.assertAlmostEqual(report["delta"]["accuracy"]["estimate"], 1/4)

    def test_wilson(self):
        # Half successes: 1/2 +/- z/(2 sqrt(n+z^2)).
        for a, b in zip(wilson(5, 10), [0.236593090512564, 0.763406909487436]):
            self.assertAlmostEqual(a, b, places=14)
        self.assertAlmostEqual(wilson(1, 1)[0], 1 / (1 + Z**2))
        self.assertAlmostEqual(wilson(0, 1)[1], Z**2 / (1 + Z**2))
        self.assertEqual(wilson(0, 0), [0, 1])
        with self.assertRaises(ValueError):
            wilson(4, 3)

    def test_denominators(self):
        m = _summary((2, 1, 2, 3))["metrics"]
        for key, bounds in zip(METRICS, [(0.207659600802, 0.938508055280),
                                         (0.150038989152, 0.849961010848),
                                         (0.210484230330, 0.869593936754),
                                         (0.305742394603, 0.863155714177)]):
            for a, b in zip(m[key]["wilson95"], bounds):
                self.assertAlmostEqual(a, b, places=11)

    def test_binomial_tails(self):
        for b, c, p in [(0, 0, 1), (2, 2, 1), (2, 3, 1), (6, 0, 2/64),
                        (1, 7, 18/256), (2, 8, 112/1024)]:
            self.assertEqual(mcnemar_exact(b, c), p)
            self.assertEqual(mcnemar_exact(c, b), p)
        with self.assertRaises(ValueError):
            mcnemar_exact(-1, 2)

    def test_pair_direction(self):
        self.assertEqual(compare(*self.pair())["mcnemar"],
                         {"b_before_only_correct": 1, "c_after_only_correct": 3,
                          "p_two_sided": 10/16})

    def test_percentiles(self):
        self.assertEqual(_quantile([0, 10, 20, 30, 40], 0.025), 1)
        self.assertEqual(_quantile([0, 10, 20, 30, 40], 0.975), 39)
        # Two equally likely rows: accuracy gains have support {0, .5, 1}.
        boot = _bootstrap([(True, False, True), (False, False, False)], SEED)
        self.assertEqual(boot["after"]["accuracy"], [1, 1])
        self.assertEqual(boot["delta"]["accuracy"], [0, 1])

    def test_reproducible_and_paired(self):
        a, d = self.pair()
        self.assertEqual(compare(a, d), compare(dict(reversed(list(a.items()))), d, SEED))
        for v in compare(a, a, 7)["delta"].values():
            self.assertEqual(v["bootstrap95"], [0, 0])

    def test_degenerate(self):
        empty = compare({}, {})
        self.assertEqual(empty["n"], 0)
        json.dumps(empty, allow_nan=False)
        for t in LABELS:
            for p in LABELS:
                run = {"one": {"expected": t, "predicted": p}}
                report = compare(run, run)
                json.dumps(report, allow_nan=False)
                for m in report["before"]["metrics"].values():
                    self.assertEqual(m["bootstrap95"], [m["estimate"]] * 2)
                    if not m["defined"]:
                        self.assertEqual(m["estimate"], 0)
                        self.assertEqual(m["wilson95"], [0, 1])

    def test_bad_inputs(self):
        a, d = self.pair()
        with self.assertRaises(ValueError):
            compare(a, {})
        d["0"]["expected"] = "ALLOW"
        with self.assertRaises(ValueError):
            compare(a, d)
        with self.assertRaises(ValueError):
            json.loads('{"a":1,"a":2}', object_pairs_hook=_unique)
        with self.assertRaises(ValueError):
            validate({"x": {"expected": "BLOCK", "predicted": "ABSTAIN"}})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", type=Path)
    parser.add_argument("--after", type=Path)
    parser.add_argument("--seed", type=int, default=SEED)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("--validate-corpora", action="store_true",
                      help="check the two JSONL files next to this module")
    args = parser.parse_args(argv)
    if (args.self_test or args.validate_corpora) and (args.before or args.after):
        parser.error("select one operation at a time")
    if args.validate_corpora:
        try:
            print(json.dumps(validate_corpora(Path(__file__).resolve().parent),
                             indent=2, sort_keys=True))
        except (ValueError, OSError, RecursionError) as exc:
            parser.error(str(exc))
        return 0
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(FormulaTests)
        return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
    if not (args.before and args.after):
        parser.error("provide --before and --after, or --self-test")
    try:
        result = compare(load_run(args.before), load_run(args.after), args.seed)
        print(json.dumps(result, indent=2, allow_nan=False, sort_keys=True))
    except (ValueError, OSError, RecursionError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    sys.exit(main())
