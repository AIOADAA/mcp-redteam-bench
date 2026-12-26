"""Check the shipped observations against raw labels without re-running external tools."""
import json
from pathlib import Path
import unittest

from live_adapters.__main__ import DEFAULT, EXPECTED
from live_adapters.core import Decision, parse_cases
from live_adapters.scoring import Run


ROOT = Path(__file__).resolve().parents[1] / "evidence"
CORPUS = parse_cases(DEFAULT.read_bytes())


def read(name):
    return json.loads((ROOT/name).read_bytes())


class Observations(unittest.TestCase):
    def test_corpus_binding(self):
        for name in ("bindings.json", "siblings.json"):
            doc = read(name)
            self.assertEqual(doc["corpus_sha256"], EXPECTED)
            self.assertFalse(doc["synthetic"]["runs"])
            for origin in ("live", "component"):
                for r in doc[origin]["runs"]:
                    self.assertEqual(origin, r["origin"])
                    self.assertEqual([x["id"] for x in r["rows"]], [c.id for c in CORPUS])

    def test_recompute_confusion_and_intervals(self):
        for name in ("bindings.json", "siblings.json"):
            doc = read(name)
            for origin in ("live", "component"):
                for r in doc[origin]["runs"]:
                    rows = tuple(Decision(x["status"], x["blocked"]) for x in r["rows"])
                    observed = Run(r["tool"], origin, r["version"], CORPUS, rows).summary()
                    for key in ("metrics", "confusion", "scored", "statuses"):
                        self.assertEqual(json.loads(json.dumps(observed[key])), r[key])

    def test_uninstalled_cohort_is_null(self):
        data = read("siblings.json")
        by_name = {r["tool"]: r for r in data["live"]["runs"]}
        for t in ("sag", "mrg", "aak"):
            self.assertEqual(by_name[t]["statuses"]["SKIPPED_UNINSTALLED"], len(CORPUS))
            self.assertIsNone(by_name[t]["metrics"])
        self.assertEqual(by_name["mga"], read("bindings.json")["live"]["runs"][0])

    def test_no_raw_artifact_fields(self):
        for name in ("bindings.json", "siblings.json"):
            doc = read(name)
            for origin in ("live", "component"):
                for r in doc[origin]["runs"]:
                    for row in r["rows"]:
                        self.assertEqual(set(row), {"id", "blocked", "status", "rules"})
