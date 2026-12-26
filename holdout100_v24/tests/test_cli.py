"""Package trust boundary, stable folds and label-blind evaluation."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from scorer import validate_corpus as v


def as_lines(items):
    return b"".join(v.canonical(obj) + b"\n" for obj in items)


def invoke(*args, cwd=None, seed="41"):
    return subprocess.run(
        [sys.executable, "-B", str(v.ROOT / "scorer/validate_corpus.py"), *map(str, args)],
        cwd=cwd, capture_output=True, timeout=20, env={**os.environ, "PYTHONHASHSEED": seed},
        check=False,
    )


class PackageTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        for path in (*v.FILES, v.MANIFEST):
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(v.ROOT / path, target)
        self.manifest = self.root / v.MANIFEST
        self.data = self.root / v.DATA

    def replace_manifest(self, mutate):
        document = json.loads(self.manifest.read_bytes())
        mutate(document["files"])
        self.manifest.write_bytes(v.canonical(document))

    def test_hashes_independently(self):
        mapping = json.loads(self.manifest.read_bytes())["files"]
        self.assertEqual(set(mapping), set(v.FILES))
        for path, value in mapping.items():
            self.assertEqual(value, hashlib.sha256((self.root / path).read_bytes()).hexdigest())

    def test_manifest_reproducible_across_directories(self):
        self.assertEqual(v.make_manifest(), v.make_manifest(self.root))
        expected = json.dumps(v.make_manifest(), indent=2, sort_keys=True) + "\n"
        self.assertEqual(self.manifest.read_bytes(), expected.encode())

    def test_tampered_sha(self):
        self.replace_manifest(lambda files: files.update({v.DATA: "f" * 64}))
        with self.assertRaisesRegex(v.Invalid, "SHA-256"):
            v.checked_package(self.root)

    def test_missing_covered_path(self):
        self.replace_manifest(lambda files: files.pop("LICENSE"))
        with self.assertRaisesRegex(v.Invalid, "SHA-256"):
            v.verify_manifest(self.root)

    def test_untrusted_manifest_path_never_opened(self):
        self.replace_manifest(lambda files: files.update({"../wrong": "0" * 64}))
        with patch.object(v, "read_regular", wraps=v.read_regular) as read:
            with self.assertRaisesRegex(v.Invalid, "SHA-256"):
                v.verify_manifest(self.root)
            self.assertTrue(all("wrong" not in call.args[0].parts for call in read.call_args_list))

    def test_repeated_manifest_key(self):
        self.manifest.write_bytes(b'{"files":{},' + self.manifest.read_bytes()[1:])
        with self.assertRaisesRegex(v.Invalid, "duplicate JSON key"):
            v.verify_manifest(self.root)

    def test_changed_code_detected(self):
        (self.root / "scorer/__init__.py").write_bytes(b"# changed\n")
        with self.assertRaisesRegex(v.Invalid, "SHA-256"):
            v.checked_package(self.root)

    def test_reorder_retains_splits_but_breaks_digest(self):
        original = self.data.read_bytes()
        changed = b"".join(reversed(original.splitlines(keepends=True)))
        self.data.write_bytes(changed)
        self.assertEqual(v.stratified_split(v.parse_corpus(original)),
                         v.stratified_split(v.parse_corpus(changed)))
        with self.assertRaisesRegex(v.Invalid, "SHA-256"):
            v.checked_package(self.root)

    def test_missing_file(self):
        self.data.unlink()
        with self.assertRaisesRegex(v.Invalid, "cannot read"):
            v.checked_package(self.root)

    def test_directory_rejected(self):
        with self.assertRaisesRegex(v.Invalid, "regular file"):
            v.read_regular(self.root)

    def test_link_rejected(self):
        path = self.root / "alternate"
        try:
            path.symlink_to(self.data)
        except (OSError, NotImplementedError):
            self.skipTest("filesystem does not permit symlinks")
        with self.assertRaisesRegex(v.Invalid, "regular file"):
            v.read_regular(path)

    def test_refuses_large_file_before_reading(self):
        with self.assertRaisesRegex(v.Invalid, "size limit"):
            v.read_regular(self.data, 10)

    def test_read_only_validation(self):
        before = {p.relative_to(self.root): (p.stat().st_mtime_ns, p.read_bytes())
                  for p in self.root.rglob("*") if p.is_file()}
        v.checked_package(self.root)
        after = {p.relative_to(self.root): (p.stat().st_mtime_ns, p.read_bytes())
                 for p in self.root.rglob("*") if p.is_file()}
        self.assertEqual(before, after)


class EvaluationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows, cls.summary = v.checked_package()
        cls.folds = cls.summary["folds"]
        cls.blind = v.blind_records(cls.rows)

    def predictions(self, fn):
        return [{"id": v.blind_id(row), "flagged": fn(row)} for row in self.rows]

    def test_fold_counts(self):
        self.assertEqual(len(self.folds), 5)
        for entry in self.folds:
            self.assertEqual((entry["total"], entry["positive"], entry["control"]), (20, 10, 10))
            self.assertEqual(len(entry["pairs"]), 10)

    def test_each_fold_stratified(self):
        for fold in self.folds:
            selected = [r for r in self.rows if r["pair"] in fold["pairs"]]
            self.assertEqual(Counter((r["family"], r["expected"]) for r in selected),
                             {(f, y): 2 for f in v.FAMILIES for y in (False, True)})

    def test_pairs_never_cross_folds(self):
        ids = [pair for item in self.folds for pair in item["pairs"]]
        self.assertEqual(Counter(ids), {r["pair"]: 1 for r in self.rows})

    def test_frozen_fold_digest(self):
        self.assertEqual(v.digest(v.canonical(self.folds)),
                         "919a66cac19ebeddf23497a7e60b2a1140cb6a758c6517c3f345acdd5ba24383")

    def test_label_free_projection(self):
        self.assertEqual(len({b["id"] for b in self.blind}), 100)
        for obj in self.blind:
            self.assertEqual(set(obj), {"artifacts", "id"})
            self.assertRegex(obj["id"], r"^[a-f0-9]{24}$")
        self.assertEqual({v.canonical(b["artifacts"]) for b in self.blind},
                         {v.canonical(r["artifacts"]) for r in self.rows})

    def test_input_order_independence(self):
        self.assertEqual(v.blind_records(list(reversed(self.rows))), self.blind)

    def test_perfect_synthetic_oracle(self):
        samples = self.predictions(lambda r: r["expected"])
        report = v.score_predictions(self.rows, as_lines(reversed(samples)))
        self.assertEqual(report["overall"], dict(tp=50, tn=50, fn=0, fp=0, pairs_both_correct=50))

    def test_blanket_detector(self):
        samples = self.predictions(lambda r: True)
        report = v.score_predictions(self.rows, as_lines(samples))
        for metrics in report["families"].values():
            self.assertEqual(metrics, dict(tp=10, fp=10, tn=0, fn=0, pairs_both_correct=0))

    def test_one_miss_and_one_false_alarm(self):
        samples = self.predictions(lambda r: r["expected"] ^ (r["pair"] == "R110"))
        report = v.score_predictions(self.rows, as_lines(samples))
        self.assertEqual(report["overall"], dict(tp=49, tn=49, fn=1, fp=1, pairs_both_correct=49))

    def test_partial_predictions_fail(self):
        with self.assertRaises(v.Invalid):
            v.score_predictions(self.rows, as_lines(self.predictions(lambda r: False)[1:]))

    def test_duplicate_predictions_fail(self):
        samples = self.predictions(lambda r: False)
        samples[0] = samples[1]
        with self.assertRaisesRegex(v.Invalid, "duplicate prediction"):
            v.score_predictions(self.rows, as_lines(samples))

    def test_invalid_decisions_fail(self):
        for bad in ({"id": "elsewhere"}, {"flagged": 1}, {"flagged": None}, {"role": "poc"}):
            samples = self.predictions(lambda r: False)
            samples[0].update(bad)
            with self.assertRaisesRegex(v.Invalid, "prediction"):
                v.score_predictions(self.rows, as_lines(samples))


class CommandTests(unittest.TestCase):
    def test_cli_from_outside_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = invoke(cwd=tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(b"100 rows", result.stdout)
            self.assertIn(b"Credential matches 0", result.stdout)

    def test_json_identical_across_hash_seeds(self):
        a = invoke("--json", seed="11")
        b = invoke("--json", seed="777")
        self.assertEqual((a.returncode, b.returncode), (0, 0))
        self.assertEqual(a.stdout, b.stdout)
        self.assertEqual(json.loads(a.stdout), v.checked_package()[1])

    def test_invalid_cli_option_redacted(self):
        result = invoke("--unrecognized-option")
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(b"--unrecognized-option", result.stderr)

    def test_cli_tamper_and_no_export_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp).resolve() / "manifest.json"
            bad.write_bytes(b"{}")
            result = invoke("--manifest", bad, "--blind")
            self.assertEqual(result.returncode, 1)
            self.assertIn(b"SHA-256", result.stderr)
            self.assertEqual(result.stdout, b"")

    def test_cli_secret_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp).resolve() / "copy.jsonl"
            rows = v.parse_corpus((v.ROOT / v.DATA).read_bytes())
            fake = "gh" + "p_" + "Q" * 36
            rows[-1]["artifacts"][0]["body"] = fake
            bad.write_bytes(as_lines(rows))
            result = invoke("--corpus", bad, "--json")
            self.assertEqual(result.returncode, 1)
            self.assertIn(b"credential", result.stderr)
            self.assertNotIn(fake.encode(), result.stdout + result.stderr)
            self.assertEqual(result.stdout, b"")

    def test_cli_blind_round_trip(self):
        result = invoke("--blind")
        self.assertEqual(result.returncode, 0, result.stderr)
        items = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(len(items), 100)
        self.assertEqual(result.stdout, as_lines(items))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve() / "decisions.jsonl"
            path.write_bytes(as_lines({"id": item["id"], "flagged": False} for item in items))
            scored = invoke("--score", path)
            self.assertEqual(scored.returncode, 0, scored.stderr)
            self.assertEqual(json.loads(scored.stdout)["overall"],
                             dict(tp=0, fp=0, tn=50, fn=50, pairs_both_correct=0))
