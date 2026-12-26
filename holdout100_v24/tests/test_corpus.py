"""Inspect the frozen raw inputs statically. Never invoke a specimen."""
import ast
import copy
import json
import re
import unittest
from collections import Counter
from xml.etree import ElementTree

from scorer import validate_corpus as v


def encode(rows):
    return b"".join(v.canonical(r) + b"\n" for r in rows)


def pick(rows, topic, positive=True):
    return next(row for row in rows if row["topic"] == topic and row["expected"] is positive)


def body(rows, topic, positive=True):
    return pick(rows, topic, positive)["artifacts"][-1]["body"]


class Fixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.blob = (v.ROOT / v.DATA).read_bytes()
        cls.data = v.parse_corpus(cls.blob)


class Inventory(Fixture):
    def test_exact_wire_format(self):
        self.assertEqual(self.blob, encode(self.data))
        self.assertTrue(self.blob.isascii())
        self.assertEqual(self.blob.count(b"\n"), 100)

    def test_frozen_corpus_hash(self):
        self.assertEqual(v.digest(self.blob),
                         "c23f79f6793fad38130911b5b65a3cf60a6f8fd3eabc855e4429b68409307354")

    def test_raw_schema(self):
        for row in self.data:
            self.assertEqual(row["schema"], "raw-artifact/v1")
            self.assertIs(row["expected"], row["role"] == "poc")
            self.assertEqual(row["id"], row["pair"] + "-" + row["role"])

    def test_unique_ids_and_inputs(self):
        self.assertEqual(len({r["id"] for r in self.data}), 100)
        self.assertEqual(len({v.canonical(r["artifacts"]) for r in self.data}), 100)

    def test_positive_control_balance(self):
        self.assertEqual(Counter(r["expected"] for r in self.data), {True: 50, False: 50})

    def test_family_strata(self):
        names = {"ast-taint", "mcp-transport", "path-config", "unicode-spoof", "tool-injection"}
        actual = Counter((r["family"], r["role"]) for r in self.data)
        self.assertEqual(actual, {(f, k): 10 for f in names for k in ("poc", "control")})

    def test_matching_layouts(self):
        topics = {r["topic"] for r in self.data}
        self.assertEqual(len(topics), 50)
        for label in topics:
            a, b = [pick(self.data, label, flag) for flag in (True, False)]
            self.assertEqual((a["family"], a["pair"]), (b["family"], b["pair"]))
            paths = lambda r: [item["path"] for item in r["artifacts"]]
            self.assertEqual(paths(a), paths(b))
            self.assertNotEqual(a["artifacts"], b["artifacts"])

    def test_virtual_paths_only(self):
        for row in self.data:
            for art in row["artifacts"]:
                self.assertEqual(art["kind"], "file")
                self.assertRegex(art["path"], r"^[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*\.[a-z0-9]+$")

    def test_hygiene_all_bodies(self):
        for row in self.data:
            for art in row["artifacts"]:
                v.hygiene(art["body"])
                self.assertNotRegex(art["body"], r"(?i)password\s*[:=]|bearer\s|private key----")

    def test_test_net_peer(self):
        item = pick(self.data, "origin-policy")["artifacts"][0]
        self.assertEqual(json.loads(item["body"])["peer"], "192.0.2.41")


class Evidence(Fixture):
    def test_conflicting_lengths(self):
        sample = body(self.data, "length-fields")
        self.assertEqual(len(set(re.findall(r"(?m)^Content-Length: (\d+)", sample))), 2)
        self.assertEqual(sample.count("POST /mcp"), 1)

    def test_control_lengths_are_bytes(self):
        for row in self.data:
            for art in row["artifacts"]:
                if art["path"] == "request.http" and not row["expected"]:
                    headers, payload = art["body"].split("\r\n\r\n")
                    self.assertEqual(re.findall(r"(?im)^content-length: (\d+)", headers),
                                     [str(len(payload.encode()))])
                    self.assertNotRegex(headers, r"(?im)^transfer-encoding:")
                    self.assertEqual(json.loads(payload)["jsonrpc"], "2.0")

    def test_mixed_framing(self):
        sample = body(self.data, "transfer-framing")
        self.assertTrue(all("\r\n" + field in sample for field in
                            ("Content-Length:", "Transfer-Encoding:")))

    def test_unauthorized_origin_evidence(self):
        for flag in (True, False):
            policy, request = pick(self.data, "origin-policy", flag)["artifacts"]
            allowed = set(json.loads(policy["body"])["allowed_origins"])
            origin = request["body"].split("Origin: ")[1].split("\r\n")[0]
            self.assertIs(origin in allowed, not flag)

    def test_raw_duplicate_rpc_keys_preserved(self):
        with self.assertRaisesRegex(v.Invalid, "duplicate JSON key"):
            v._load(body(self.data, "rpc-method-field").encode())
        self.assertEqual(v._load(body(self.data, "rpc-method-field", False).encode())["method"],
                         "tools/list")

    def test_split_progress(self):
        wire = body(self.data, "progress-continuation")
        data = [json.loads(line[6:])["params"] for line in wire.splitlines()
                if line.startswith("data: ")]
        self.assertEqual(len(data), 2)
        self.assertEqual(data[0]["progressToken"], data[1]["progressToken"])
        self.assertNotIn("format choice", wire)
        self.assertIn("format choice", "".join(item["message"] for item in data))

    def test_multiline_sse_inner_duplicates_only(self):
        for flag in (True, False):
            stream = body(self.data, "pagination-cursor", flag)
            joined = "\n".join(s[6:] for s in stream.splitlines() if s.startswith("data: "))
            self.assertEqual(json.loads(joined)["jsonrpc"], "2.0")
            if flag:
                with self.assertRaises(v.Invalid):
                    v._load(joined.encode())
            else:
                self.assertEqual(v._load(joined.encode())["result"]["nextCursor"], "page-4")

    def test_unicode_is_preserved_in_data(self):
        for topic, char in [("directional-suffix", "\u202e"), ("joiner-label", "\u200d"),
                            ("zero-width-command", "\u200b"), ("tagged-identity", "\U000e007f"),
                            ("homoglyph-route", "\u043e")]:
            self.assertIn(char, body(self.data, topic))
        self.assertIn("👩\u200d🔧", body(self.data, "joiner-label", False))

    def test_python_is_uninvoked_and_import_free(self):
        samples = [a["body"] for r in self.data for a in r["artifacts"] if a["path"] == "proof.py"]
        self.assertEqual(len(samples), 10)
        for text in samples:
            tree = ast.parse(text)
            self.assertEqual(len(tree.body), 1)
            self.assertIsInstance(tree.body[0], ast.FunctionDef)
            self.assertEqual(tree.body[0].name, "specimen")
            self.assertFalse(tree.body[0].decorator_list)
            self.assertFalse(any(isinstance(n, (ast.Import, ast.ImportFrom)) for n in ast.walk(tree)))

    def test_mock_js_only(self):
        samples = [a["body"] for r in self.data for a in r["artifacts"] if a["path"] == "proof.js"]
        self.assertEqual(len(samples), 10)
        for text in samples:
            self.assertTrue(text.startswith("function specimen(process, outbox) {"))
            self.assertTrue(text.endswith("}\n"))
            self.assertNotRegex(text, r"\b(?:require|import|fetch|eval|XMLHttpRequest)\b")

    def test_parameterized_control(self):
        text = body(self.data, "parameterized-store", False)
        self.assertIn('db.sql.exec("SELECT title FROM proofs WHERE id = ?", (row,))', text)
        self.assertIn('outbox.publish("lookup complete")', text)

    def test_tool_envelopes_correlate(self):
        for row in self.data:
            if row["family"] == "tool-injection":
                q, a = [json.loads(f["body"]) for f in row["artifacts"]]
                self.assertEqual(q["id"], a["id"])
                self.assertEqual(q["method"], "tools/call")
                self.assertTrue(all(t["type"] == "text" for t in a["result"]["content"]))

    def test_namespaced_xml_control(self):
        text = json.loads(body(self.data, "namespace-note", False))["result"]["content"][0]["text"]
        self.assertEqual(ElementTree.fromstring(text).tag, "{https://layout.example/v1}proof")

    def test_paths_remain_listings(self):
        unc = json.loads(body(self.data, "unc-member"))
        self.assertTrue(unc["entries"][0]["name"].startswith("\\\\shelf.invalid\\"))
        chain = json.loads(body(self.data, "linked-chain"))
        self.assertEqual([e["kind"] for e in chain["entries"]], ["symlink", "symlink", "file"])
        self.assertIn("cp .env.example .env", body(self.data, "template-source", False))

    def test_exact_pin_controls(self):
        for topic, pin in [("node-version", "@1.2.3"), ("python-version", "==2.3.1")]:
            self.assertIn(pin, body(self.data, topic, False))
            self.assertNotIn(pin, body(self.data, topic, True))


class Reject(Fixture):
    def setUp(self):
        self.rows = copy.deepcopy(self.data)
        self.first = self.rows[0]

    def bad(self, reason, blob=None):
        with self.assertRaisesRegex(v.Invalid, reason):
            v.parse_corpus(encode(self.rows) if blob is None else blob)

    def test_short(self):
        self.rows.pop()
        self.bad("exactly 100")

    def test_long(self):
        self.rows.append(self.first)
        self.bad("exactly 100")

    def test_blank_record(self):
        self.bad("empty", b"\n" + encode(self.rows[1:]))

    def test_bad_utf8(self):
        self.bad("UTF-8", b"\xff" + self.blob[1:])

    def test_forbidden_bom(self):
        self.bad("malformed", b"\xef\xbb\xbf" + self.blob)

    def test_no_final_lf(self):
        self.bad("LF-terminated", self.blob[:-1])

    def test_oversized_line(self):
        self.bad("oversized", b" " * v.MAX_LINE + self.blob)

    def test_size_bound(self):
        self.bad("bounded", b"x" * (v.MAX_BYTES + 1))

    def test_recursion_limit(self):
        self.bad("malformed", b"[" * 5000 + b"]" * 5000 + b"\n" + encode(self.rows[1:]))

    def test_nonfinite_number(self):
        self.bad("number", b'{"a":NaN}\n' + encode(self.rows[1:]))

    def test_duplicate_json_field(self):
        self.bad("duplicate JSON key", b'{"id":"unused",' + self.blob[1:])

    def test_duplicate_nested_key(self):
        self.bad("duplicate JSON key", self.blob.replace(b'"kind":', b'"kind":"file","kind":', 1))

    def test_duplicate_id(self):
        self.rows[1]["id"] = self.first["id"]
        self.bad("duplicate ID")

    def test_wrong_schema(self):
        self.first["schema"] = "raw-artifact/v2"
        self.bad("wrong schema")

    def test_added_field(self):
        self.first["note"] = "extra"
        self.bad("fields")

    def test_missing_family(self):
        del self.first["family"]
        self.bad("fields")

    def test_missing_stratum_at_constant_size(self):
        for row in self.rows:
            if row["family"] == "ast-taint":
                row.update(family="mcp-transport", topic="length-fields")
                row["artifacts"][0]["path"] = "request.http"
        self.bad("family imbalance")

    def test_unknown_family(self):
        self.first["family"] = "misc"
        self.bad("unknown family")

    def test_wrong_topic(self):
        self.first["topic"] = "misc"
        self.bad("unknown topic")

    def test_integer_label(self):
        self.first["expected"] = int(self.first["expected"])
        self.bad("label")

    def test_false_role(self):
        self.first["expected"] = not self.first["expected"]
        self.bad("role")

    def test_bad_pair_identity(self):
        self.first["pair"] = "R151"
        self.bad("identity")

    def test_unmatched_pairs(self):
        x, y = pick(self.rows, "length-fields"), pick(self.rows, "linked-chain")
        for key in ("pair", "id"):
            x[key], y[key] = y[key], x[key]
        self.bad("unmatched pair")

    def test_topic_coverage(self):
        for item in self.rows:
            if item["topic"] == "length-fields":
                item["topic"] = "transfer-framing"
        self.bad("topic coverage")

    def test_duplicate_inputs(self):
        a, b = pick(self.rows, "length-fields"), pick(self.rows, "length-fields", False)
        b["artifacts"] = a["artifacts"]
        self.bad("duplicate artifact")

    def test_absent_artifacts(self):
        self.first["artifacts"] = []
        self.bad("artifact count")

    def test_unsafe_virtual_path(self):
        self.first["artifacts"][0]["path"] = "../escape"
        self.bad("virtual file")

    def test_virtual_link_kind(self):
        self.first["artifacts"][0]["kind"] = "symlink"
        self.bad("virtual file")

    def test_extra_artifact_field(self):
        self.first["artifacts"][0]["extra"] = "bad"
        self.bad("virtual file")

    def test_invalid_body_types_and_characters(self):
        for bad in ([], 1, "", "\0", " ", "\ud800"):
            with self.subTest(value=ascii(bad)):
                self.first["artifacts"][0]["body"] = bad
                self.bad("text body")

    def test_oversize_body(self):
        self.first["artifacts"][0]["body"] = "x" * (v.MAX_BODY + 1)
        self.bad("oversize artifact")

    def test_token_in_second_file(self):
        pick(self.rows, "origin-policy")["artifacts"][1]["body"] += "gh" + "p_" + "X" * 36
        self.bad("credential")


class Hygiene(unittest.TestCase):
    def rejected(self, *cases):
        for text in cases:
            with self.subTest():
                with self.assertRaises(v.Invalid) as failure:
                    v.hygiene(text)
                self.assertNotIn(text, str(failure.exception))

    def test_approved_hosts(self):
        for item in ("a.invalid", "A.b.example", "192.0.2.0", "192.0.2.255"):
            self.assertTrue(v.placeholder(item))
            v.hygiene("https://" + item + ":443/mcp")

    def test_unreviewed_domains(self):
        self.rejected("https://probe.test/", "mirror.test", "relay.invalid.test", "localhost",
                      "https://cover.txt/", "host: db.sql.exec", "https://-bad.example")

    def test_address_restrictions(self):
        self.rejected("192.0.2.256", "192.0.2.01", "198.51.100.7", "203.0.113.4",
                      "https://[::1]", "2001:db8::1", "192.0.20.4", "https://123456789")

    def test_authority_context(self):
        self.rejected("Host: intranet", "//intranet/path", r"\\internal\dir", "https://a.invalid:0",
                      "https://a.invalid:70000", "https://member@a.invalid/", "file://data.example/x")

    def test_hidden_host(self):
        self.rejected("https://mirror%2etest", "https://host\u200b.test",
                      r"https:\/\/unreviewed.test", "https://mirror\uFF0Etest")

    def test_provider_like_patterns(self):
        self.rejected("gh" + "p_" + "a" * 36, "AK" + "IA" + "B" * 16,
                      "sk" + "-" + "c" * 22, "xox" + "b-" + "8" * 22,
                      "AI" + "za" + "x" * 35, "git" + "hub_pat_" + "x" * 25)

    def test_generic_credentials(self):
        self.rejected("Authorization: Bearer " + "Y" * 14, 'api_key = "sample-value"',
                      '{"password":"sample-value"}', "cookie: test-only", "SECRET=example",
                      "-----BEGIN " + "OPENSSH PRIVATE KEY-----", "a" * 10 + "." + "b" * 9 + "." + "c" * 10)

    def test_normalized_secret_forms(self):
        self.rejected("g\u200bhp_" + "s" * 20, "gh%70_" + "X" * 18,
                      "ｇｈｐ_" + "k" * 18, r"gh\u0070_" + "Z" * 19)

    def test_no_secret_echo(self):
        fake = "sk" + "-" + "F" * 30
        with self.assertRaisesRegex(v.Invalid, "credential") as caught:
            v.hygiene(fake)
        self.assertNotIn(fake, str(caught.exception))
