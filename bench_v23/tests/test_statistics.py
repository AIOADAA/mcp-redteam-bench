import math
from fractions import Fraction
import unittest

from live_adapters.core import Artifact, Case, Decision, Hit
from live_adapters.runner import benchmark, release_report, run_plugin
from live_adapters.scoring import Run, compare, mcnemar_exact, synthetic, wilson95


class MathTests(unittest.TestCase):
    def test_wilson_midpoint(self):
        low, high = wilson95(5, 10)
        self.assertAlmostEqual(low, 0.236593090512564, places=13)
        self.assertAlmostEqual(high, 0.763406909487436, places=13)

    def test_wilson_extremes(self):
        self.assertEqual(wilson95(0, 10)[0], 0)
        self.assertAlmostEqual(wilson95(0, 10)[1], 0.2775327998628892, places=13)
        self.assertEqual(wilson95(10, 10)[1], 1)
        self.assertAlmostEqual(wilson95(10, 10)[0], 0.7224672001371108, places=13)

    def test_wilson_symmetry_and_bounds(self):
        for n in range(1, 60):
            for k in range(n+1):
                a, b = wilson95(k, n)
                self.assertTrue(0 <= a <= k/n <= b <= 1)
                self.assertAlmostEqual(1-b, wilson95(n-k, n)[0], places=13)

    def test_wilson_no_trials(self):
        self.assertIsNone(wilson95(0, 0))

    def test_wilson_bad_k(self):
        for pair in ((-1, 8), (1, 0), (3, 2), (False, 2), (2.0, 5)):
            with self.assertRaises(ValueError):
                wilson95(*pair)

    def test_mcnemar_equal(self):
        for args in ((0, 0), (1, 1), (30, 30), (2, 3)):
            self.assertEqual(mcnemar_exact(*args), 1)

    def test_exact_values(self):
        self.assertEqual(mcnemar_exact(1, 9), Fraction(11, 512))
        self.assertEqual(mcnemar_exact(0, 5), Fraction(1, 16))
        self.assertEqual(mcnemar_exact(2, 8), Fraction(7, 64))

    def test_independent_enumeration(self):
        for n in range(24):
            for k in range(n+1):
                tail = sum(math.comb(n, j) for j in range(min(k, n-k)+1))
                self.assertEqual(mcnemar_exact(k, n-k), min(1, Fraction(2*tail, 2**n)))

    def test_extreme_imbalance_preserves_exact_probability(self):
        self.assertEqual(mcnemar_exact(0, 2000), Fraction(1, 2**1999))

    def test_mcnemar_invalid(self):
        for pair in ((-1, 0), (False, 3), (1, 0.5), (10000, 1)):
            with self.assertRaises(ValueError):
                mcnemar_exact(*pair)


def case(i, truth, text=None):
    return Case(f"unit-{i}", truth, (Artifact("sample.py", text or str(i)),))


C = tuple(case(i, i % 2 == 0) for i in range(4))
D = lambda b: Decision("SCORED", b)
ERR = Decision("ERROR")
MISSING = Decision("SKIPPED_UNINSTALLED")
NA = Decision("SKIPPED_UNSUPPORTED")


def run(rows, name="sag", cases=C, version="2.0"):
    return Run(name, "live", version, cases, tuple(rows))


class EvidenceTests(unittest.TestCase):
    def test_confusion(self):
        summary = run(map(D, (True, True, False, False))).summary()
        self.assertEqual(summary["confusion"], dict(TP=1, FP=1, TN=1, FN=1))
        self.assertEqual(summary["metrics"]["recall"]["estimate"], .5)
        self.assertEqual(summary["metrics"]["accuracy"]["n"], 4)

    def test_missing_is_not_clean(self):
        s = run([MISSING]*4).summary()
        self.assertEqual(s["statuses"]["SKIPPED_UNINSTALLED"], 4)
        self.assertIsNone(s["confusion"])
        self.assertIsNone(s["metrics"])

    def test_partial_coverage(self):
        s = run([ERR, MISSING, D(True), NA]).summary()
        self.assertEqual(s["scored"], 1)
        self.assertIsNone(s["metrics"]["specificity"]["estimate"])
        self.assertEqual(s["confusion"], dict(TP=1, FP=0, TN=0, FN=0))

    def test_undefined_precision(self):
        s = run([D(False)]*4).summary()
        self.assertIsNone(s["metrics"]["precision"]["wilson95"])
        self.assertEqual(s["metrics"]["recall"]["estimate"], 0)

    def test_no_hidden_truth(self):
        seen = []
        def predict(files):
            seen.append(files)
            return False
        synthetic("baseline", C, predict)
        self.assertEqual(seen, [c.artifacts for c in C])
        self.assertFalse(hasattr(seen[0][0], "expected"))

    def test_stub_nonbool_is_error(self):
        r = synthetic("bad", C, lambda files: 1)
        self.assertEqual(r.decisions, (ERR,)*4)

    def test_external_contract(self):
        r = run_plugin("other", C, lambda files: NA if files[0].body == "0" else D(True))
        self.assertEqual(r.origin, "external")
        self.assertEqual(r.summary()["scored"], 3)

    def test_external_exceptions_redacted(self):
        r = run_plugin("other", C, lambda files: 1/0)
        self.assertEqual(r.decisions, (ERR,)*4)
        self.assertNotIn("division", str(r.summary()))

    def test_reserved_names(self):
        with self.assertRaises(ValueError):
            synthetic("sag", C, lambda f: False)
        with self.assertRaises(ValueError):
            run_plugin("mrg", C, lambda f: D(True))

    def test_provenance_names_cannot_cross_cohorts(self):
        for tool, origin in [("sag-passes", "live"), ("custom", "live"), ("sag", "component")]:
            with self.assertRaises(ValueError):
                Run(tool, origin, "0.0", C, (ERR,)*4)

    def test_no_mixed_pairing(self):
        a, b = run([D(True)]*4), synthetic("baseline", C, lambda f: False)
        with self.assertRaises(ValueError):
            compare(a, b)
        report = benchmark([a, b], "a"*64)
        self.assertEqual(report["live"]["paired"], [])
        self.assertEqual(len(report["synthetic"]["runs"]), 1)

    def test_paired_correctness_not_raw_positives(self):
        a = run([D(c.expected) for c in C])
        b = run([D(not c.expected) for c in C], "aak")
        stats = compare(a, b)
        self.assertEqual(stats["left_only_correct"], 4)
        self.assertEqual(stats["p_exact"], "1/8")

    def test_paired_match_id_not_order(self):
        a = run([D(True), D(False), ERR, NA])
        b = run([MISSING, ERR, D(False), D(True)], "mga", C[::-1])
        stats = compare(a, b)
        self.assertEqual(stats["both_correct"], 2)
        self.assertEqual(stats["excluded"], 2)
        self.assertEqual(stats["p"], 1)

    def test_no_paired_cases(self):
        res = compare(run([ERR]*4), run([D(False)]*4, "aak"))
        self.assertIsNone(res["p_exact"])
        self.assertIsNone(res["p"])

    def test_changed_content_or_truth_refused(self):
        for first in (case(0, False), case(0, True, "changed")):
            with self.assertRaises(ValueError):
                compare(run([ERR]*4), run([ERR]*4, "mrg", (first, *C[1:])))

    def test_bad_run_cardinality(self):
        for cases in (C, (), (C[0],)*2):
            with self.assertRaises(ValueError):
                run([ERR, ERR], cases=cases)

    def test_impossible_decisions(self):
        for data in (("ERROR", False), ("SCORED", 1), ("PASS", True),
                     ("SCORED", False, (Hit("R", "high"),))):
            with self.assertRaises(ValueError):
                Decision(*data)

    def test_no_incomplete_release(self):
        for r in (run([ERR]*4), run([MISSING]*4), run([NA]*4), run([D(True)]*4, version=None),
                  synthetic("fake", C, lambda f: True)):
            with self.assertRaises(ValueError):
                release_report(r, "b"*64)

    def test_export_reports_coverage(self):
        report = release_report(run([NA, NA, D(True), D(False)]), "a"*64)
        self.assertEqual(report["corpus_size"], 4)
        self.assertEqual(report["units"][0]["input_sha256"], C[2].sha256)
        self.assertEqual(len(report["units"]), 2)
