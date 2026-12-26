import copy
import hashlib
from html.parser import HTMLParser
import io
import json
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stderr

from live_adapters.core import canonical, digest
from release_diff import diff_releases as diff

ROOT = Path(__file__).resolve().parents[1]


class Inspector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.urls = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.urls.extend(value for key, value in attrs if key in ("src", "href"))


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.a, self.b = [json.loads((ROOT / "examples" / (k+".json")).read_bytes())
                          for k in ("before", "after")]

    def result(self):
        return diff.compare(self.a, self.b)

    def reject(self):
        with self.assertRaises(ValueError):
            self.result()

    def test_each_transition_once(self):
        d = self.result()
        self.assertEqual([d[k] for k in diff.BUCKETS], [["review-one"], ["review-two"],
                                                       ["review-three"], ["review-four"]])
        self.assertEqual(d["blocked_delta"], 0)
        self.assertEqual(d["counts"]["rule_changes"], 3)

    def test_reverse_decision_symmetry(self):
        d, rev = self.result(), diff.compare(self.b, self.a)
        self.assertEqual(d["newly_allowed"], rev["newly_blocked"])
        self.assertEqual(d["unchanged_allowed"], rev["unchanged_allowed"])
        for l, r in zip(d["rule_changes"], rev["rule_changes"]):
            self.assertEqual(l["added"], r["removed"])

    def test_rule_only_change(self):
        d = self.result()
        self.assertIn({"id": "review-three", "added": ["R-2"], "removed": ["R-1"]},
                      d["rule_changes"])

    def test_all_unchanged(self):
        d = diff.compare(self.a, self.a)
        self.assertEqual(d["rule_changes"], [])
        self.assertEqual(len(d["unchanged_allowed"]), 2)
        self.assertEqual(d["newly_blocked"], [])

    def test_multiple_rules_order_insensitive(self):
        self.a["units"][0]["rules"] = ["Z", "A", "B"]
        self.b["units"][0]["rules"] = ["A", "B", "Z"]
        self.assertNotIn("review-one", [c["id"] for c in self.result()["rule_changes"]])

    def test_reordered_units(self):
        old = self.result()
        self.b["units"].reverse()
        new = self.result()
        for k in (*diff.BUCKETS, "rule_changes"):
            self.assertEqual(old[k], new[k])

    def test_missing_unit(self):
        self.a["units"].pop()
        self.reject()

    def test_extra_unit(self):
        self.b["units"].append(dict(self.b["units"][0], id="extra"))
        self.reject()

    def test_duplicate_unit(self):
        self.b["units"][1]["id"] = self.b["units"][0]["id"]
        self.reject()

    def test_duplicate_rules(self):
        self.b["units"][1]["rules"] = ["same", "same"]
        self.reject()

    def test_disjoint_same_size(self):
        self.a["units"][1]["id"] = "alternative"
        self.reject()

    def test_changed_corpus(self):
        self.b["corpus_sha256"] = "0"*64
        self.reject()

    def test_missing_digest(self):
        del self.a["corpus_sha256"]
        self.reject()

    def test_hash_per_unit(self):
        self.b["units"][1]["input_sha256"] = "0"*64
        self.reject()

    def test_partial_hash_coverage(self):
        del self.b["units"][0]["input_sha256"]
        self.reject()

    def test_no_hash_coverage_disclosed(self):
        for report in (self.a, self.b):
            for row in report["units"]:
                del row["input_sha256"]
        d = self.result()
        self.assertFalse(d["unit_hashes_checked"])
        self.assertIn("were not supplied", diff.markdown(d))

    def test_tool_mismatch(self):
        self.b["tool"] = "different"
        self.reject()

    def test_corpus_size_mismatch(self):
        self.a["corpus_size"] = 40
        self.reject()

    def test_missing_version(self):
        del self.b["version"]
        self.reject()

    def test_truthy_string_refused(self):
        self.a["units"][1]["blocked"] = "false"
        self.reject()

    def test_incomplete(self):
        for value in ("ERROR", "SKIPPED_UNINSTALLED", "SKIPPED_UNSUPPORTED"):
            self.a["units"][0]["status"] = value
            self.reject()

    def test_report_errors(self):
        self.a["errors"] = 1
        self.reject()

    def test_control_char_refused(self):
        self.a["version"] = "1\u202e2"
        self.reject()

    def test_html_and_md_escaping(self):
        attack = """</td><script>alert("x")</script><img src=x>|[a](b)&'"""
        self.a["version"] = self.a["tool"] = self.b["tool"] = attack
        self.b["units"][0]["rules"] = [attack]
        self.a["units"][0]["id"] = self.b["units"][0]["id"] = attack
        d = self.result()
        page, md = diff.html_report(d), diff.markdown(d)
        parser = Inspector()
        parser.feed(page)
        self.assertFalse(set(parser.tags) & {"script", "img"})
        self.assertFalse(parser.urls)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("&quot;", page)
        self.assertNotIn("<script>", md)
        self.assertNotIn("[a](b)", md)
        self.assertIn("&#124;", md)

    def test_html_print_and_csp(self):
        page = diff.html_report(self.result())
        self.assertIn("@media print", page)
        self.assertIn("default-src 'none'", page)
        self.assertIn("review-two", page)
        self.assertIn("R-7", page)

    def test_source_extras_not_serialized(self):
        self.a["units"][0]["evidence"] = "private snippet"
        for body in diff.render(self.result()).values():
            self.assertNotIn(b"private snippet", body)

    def test_checksums_and_canonical(self):
        d = self.result()
        rendered = diff.render(d)
        self.assertEqual(rendered["diff.json"], canonical(d)+b"\n")
        self.assertEqual(d["report_sha256"]["before"], digest(canonical(self.a)))
        for line in rendered["SHA256SUMS"].decode().splitlines():
            sha, name = line.split("  ")
            self.assertEqual(hashlib.sha256(rendered[name]).hexdigest(), sha)

    def test_no_mutation_and_repeatable(self):
        reference = copy.deepcopy(self.a)
        self.assertEqual(diff.render(self.result()), diff.render(self.result()))
        self.assertEqual(self.a, reference)

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()/"out"
            diff.write_reports(root, self.result())
            self.assertEqual(len(list(root.iterdir())), 4)
            with self.assertRaises(ValueError):
                diff.write_reports(root, self.result())

    def test_cli_reject_dupe_fields_atomically(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp).resolve()
            (p/"a").write_text('{"version":"v","version":"w"}')
            with redirect_stderr(io.StringIO()):
                rc = diff.main([str(p/"a"), str(p/"a"), "--out", str(p/"out")])
            self.assertEqual(rc, 2)
            self.assertFalse((p/"out").exists())
