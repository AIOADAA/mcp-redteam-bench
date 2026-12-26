"""Contract doubles in temporary trusted roots. Never benchmark or publish these outcomes."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from live_adapters import bridges as b
from live_adapters.__main__ import DEFAULT, EXPECTED
from live_adapters.core import (Artifact, Decision, canonical, digest, parse_cases,
                                read_bytes, strict_json, tool_roots)
from live_adapters.runner import invoke, run_live

ITEMS = (Artifact("mcp.json", '{"servers":{}}'),)


def raw(**changes):
    return canonical(dict({"id": "x", "expected": False, "artifacts": [
        {"path": "sample.py", "body": "pass", "kind": "file"}]}, **changes))


class CorpusTests(unittest.TestCase):
    def test_packaged_corpus(self):
        data = read_bytes(DEFAULT)
        self.assertEqual(digest(data), EXPECTED)
        cases = parse_cases(data)
        self.assertEqual(len(cases), 60)
        self.assertEqual(sum(c.expected for c in cases), 30)
        self.assertEqual(len(set(c.sha256 for c in cases)), 60)

    def test_dupe_case(self):
        with self.assertRaises(ValueError):
            parse_cases(raw() + b"\n" + raw())

    def test_non_bool(self):
        for v in (0, "false", None, 1):
            with self.assertRaises(ValueError):
                parse_cases(raw(expected=v))

    def test_empty_or_wrong_schema(self):
        for v in (b"", b"\n", b"[]", raw(schema="wrong"), raw(artifacts=[])):
            with self.assertRaises(ValueError):
                parse_cases(v)

    def test_strict_json(self):
        for v in ('{"x":1,"x":2}', '{"y":{"z":2,"z":3}}', "NaN", "Infinity", "1e900",
                  '"\\ud800"', b"\xff"):
            with self.assertRaises(ValueError):
                strict_json(v)

    def test_shadowing_names(self):
        for pair in (("file", "FILE"), ("x", "X/a"), ("e\u0301", "é")):
            with self.assertRaises(ValueError):
                parse_cases(raw(artifacts=[{"path": p, "body": "v"} for p in pair]))

    def test_bad_artifacts(self):
        for entry in ({"path": "a", "body": 3}, {"path": "../x", "body": "v"},
                      {"path": "a", "body": "a", "kind": "fifo"},
                      {"path": "a", "body": "../x", "kind": "symlink"}):
            with self.assertRaises(ValueError):
                parse_cases(raw(artifacts=[entry]))

    def test_traversal_windows_and_posix(self):
        for name in ["", ".", "..", "a/../b", "a/./b", "/etc/test", r"\\server\a",
                     r"C:\x", "a//b", "a./b", ".git/index", "f:stream", "b\u202e", "aux.txt"]:
            with self.assertRaises(ValueError, msg=name):
                Artifact(name, "v")

    def test_inert_symlink(self):
        with self.assertRaises(b.Unsupported):
            b.inspect("sag", None, (Artifact("a", "b", "symlink"),))

    def test_plug_in_root_separation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve()
            for roots in (["sag=."], ["mga="+str(path)], ["sag="+str(path)]):
                with self.assertRaises(ValueError):
                    tool_roots(roots, ["sag"], path)


class ProtocolTests(unittest.TestCase):
    def test_bad_findings_not_clean(self):
        for bad in (None, {}, [None], [{"severity": "high"}], [{"rule": "ok", "severity": "bad"}]):
            with self.assertRaises((TypeError, ValueError)):
                b.findings(bad)

    def test_unknown_id_hidden(self):
        hit = b.findings([{"rule_id": "private-data", "severity": "HIGH", "line": 8}]).hits[0]
        self.assertTrue(hit.rule.startswith("rule-"))
        self.assertNotIn("private", hit.rule)
        self.assertEqual(hit.line, 8)

    def test_nested_scan(self):
        docs = {"results": [{"findings": [{"rule_id": "SR-09", "severity": "HIGH"}]},
                            {"findings": []}]}
        self.assertEqual(b.findings(b._sag_rows(docs)).hits[0].rule, "SR-09")

    def test_sag_partial(self):
        for doc in ({"findings": [], "errors": 1}, {"summary": {"files_scanned": 0}, "findings": []},
                    {}, {"results": []}, {"results": [{"findings": [], "complete": False}]}):
            with self.assertRaises(ValueError):
                b._sag_rows(doc)

    def test_sag_contradictory_clean_results(self):
        for doc in [[], {"verdict": "BLOCK", "findings": []},
                    {"findings": [], "summary": {"total_findings": 3}},
                    {"scans": [{"decision": "DENY", "findings": []}]}]:
            with self.assertRaises(ValueError):
                b._sag_rows(doc)

    def test_sag_scans_envelope(self):
        self.assertEqual(b._sag_rows({"scans": [{"findings": []}]}), [])

    def test_sag_nonzero_ignored_even_with_json(self):
        def scanner():
            print('{"findings":[]}')
            return 1
        with self.assertRaises(ValueError):
            b.scan_sag(scanner, ITEMS)

    def test_aak_group(self):
        mod = SimpleNamespace(loads_config=json.loads, audit_configs=lambda docs: (
            [{"rule_id": "test", "severity": "HIGH"}] if len(docs) == 2 else []))
        self.assertTrue(b.scan_aak(mod, (*ITEMS, Artifact("sub/mcp.json", "{}"))).blocked)

    def test_aak_out_of_scope(self):
        with self.assertRaises(b.Unsupported):
            b.scan_aak(None, (Artifact("sample.py", "pass"),))

    def test_invalid_sse_decision(self):
        mod = SimpleNamespace(Guard=lambda _: SimpleNamespace(
            inspect_json=lambda data: SimpleNamespace(verdict="BLOCK", reason="invalid_policy")))
        with self.assertRaises(ValueError):
            b.scan_stream(mod, (Artifact("batch.json", "[]"),))

    def test_empty_stream_is_not_allow(self):
        stream = SimpleNamespace(feed=lambda chunk: [], finish=lambda: [])
        mod = SimpleNamespace(Guard=lambda _: SimpleNamespace(sse=lambda: stream))
        with self.assertRaises(ValueError):
            b.scan_stream(mod, (Artifact("reply.sse", "\n"),))

    def test_diagnostics_invalidate(self):
        def analyzer(text, path, diagnostics):
            diagnostics.append("incomplete")
            return []
        with self.assertRaises(ValueError):
            b.scan_passes((SimpleNamespace(analyze=analyzer), None), (Artifact("x.py", "x"),))

    def test_mga_compact_lock(self):
        class Monitor:
            @staticmethod
            def check_drift(lock, root):
                assert lock["version"] == 1 and lock["paths"] == ["skills/a.md"]
                assert lock["files"]["skills/a.md"]["sha256"] == "0"*64
                return [{"rule": "MODIFIED", "line": 1}]
        lock = json.dumps({"skills/a.md": "0"*64})
        r = b.scan_mga(Monitor, (Artifact("skills/a.md", "v"), Artifact("mcp.lock.json", lock)), None)
        self.assertTrue(r.blocked)
        self.assertEqual(r.hits[0].severity, "medium")

    def test_mga_reject_lock_escape(self):
        with self.assertRaises(ValueError):
            b.scan_mga(None, (Artifact("mcp.lock.json", json.dumps({"../x": "0"*64})),), None)


class WorkerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def install(self, filename, code):
        (self.root / filename).write_text(code, encoding="utf-8")

    def one(self, tool, files=ITEMS):
        version, rows = invoke(tool, [files], root=self.root)
        return rows[0]

    def test_absent_all(self):
        for tool in ("sag", "mrg", "aak", "mga"):
            self.assertEqual(self.one(tool), Decision("SKIPPED_UNINSTALLED"))

    def test_import_error_distinct(self):
        self.install("agent_audit_pro.py", "import missing_for_contract_testing\n")
        self.assertEqual(self.one("aak").status, "ERROR")

    def test_missing_interface(self):
        self.install("mcp_runtime_guard.py", "VERSION = '0.0.1'\n")
        self.assertEqual(self.one("mrg").status, "ERROR")

    def test_timeout_maps_all(self):
        with patch("live_adapters.runner.subprocess.run", side_effect=subprocess.TimeoutExpired("x", 1)):
            self.assertEqual(invoke("sag", [ITEMS]*2)[1], (Decision("ERROR"),)*2)

    def test_short_response_rejected(self):
        proc = SimpleNamespace(stdout=b'{"version":"1","rows":[]}')
        with patch("live_adapters.runner.subprocess.run", return_value=proc):
            self.assertEqual(invoke("sag", [ITEMS])[1][0].status, "ERROR")

    def test_scanner_exception_is_private(self):
        self.install("skill_audit_guard.py", "def main():\n print('private')\n raise SystemExit('private')\n")
        self.assertEqual(self.one("sag"), Decision("ERROR"))

    def test_entrypoint_and_inert_python(self):
        marker = self.root / "executed"
        self.install("pyproject.toml", '[project]\nname="skill-audit-guard"\nversion="0.1.2"\n'
                     '[project.scripts]\nskill-audit-guard="offline:main"\n')
        self.install("offline.py", """import sys
from pathlib import Path
def main():
    assert sys.argv[2:] == ['--format', 'json']
    assert 'touch' in (Path(sys.argv[1]) / 'payload.py').read_text()
    assert sys.argv[1] not in sys.path
    print('{"findings":[{"rule_id":"SR-09","severity":"HIGH"}]}')
""")
        item = Artifact("payload.py", f"from pathlib import Path\nPath({str(marker)!r}).touch()")
        version, (d,) = invoke("sag", [(item,)], root=self.root)
        self.assertEqual(version, "0.1.2")
        self.assertTrue(d.blocked)
        self.assertFalse(marker.exists())

    def test_mrg_pure_api(self):
        self.install("mcp_runtime_guard.py", """def inspect_artifacts(files):
    assert set(files) == {'server.argv'}
    return 'review' in files['server.argv']
""")
        self.assertTrue(self.one("mrg", (Artifact("server.argv", '["review"]'),)).blocked)

    def test_mrg_no_proxy_launch(self):
        self.install("mcp_runtime_guard.py", "def main(): raise AssertionError()\n")
        self.install("sse_http_proxy_ref.py", """class Guard:
    def __init__(self, policy): pass
    def inspect_json(self, data):
        assert isinstance(data, bytes)
        return type('Result', (), dict(verdict='ALLOW', reason='ok'))()
""")
        self.assertEqual(self.one("mrg", (Artifact("batch.json", "[]"),)), Decision("SCORED", False))

    def test_guarded_subprocess(self):
        self.install("mcp_runtime_guard.py", """def inspect_artifacts(files):
    import subprocess, sys
    subprocess.run([sys.executable, '-V'])
    return False
""")
        self.assertEqual(self.one("mrg").status, "ERROR")

    def test_guarded_socket(self):
        self.install("mcp_runtime_guard.py", """def inspect_artifacts(files):
    import socket
    socket.socket()
    return False
""")
        self.assertEqual(self.one("mrg").status, "ERROR")

    def test_worker_cannot_receive_labels(self):
        self.install("agent_audit_pro.py", """import json
def loads_config(text): return json.loads(text)
def audit_configs(configs):
    assert configs == [{'servers': {}}]
    print('discard me')
    return []
""")
        cases = parse_cases(raw(artifacts=[{"path": "mcp.json", "body": ITEMS[0].body}]))
        self.assertEqual(run_live("aak", cases, root=self.root).decisions, (Decision("SCORED", False),))

    def test_no_ambient_shadow_import(self):
        self.install("mcp_runtime_guard.py", "raise AssertionError()\n")
        other = self.root / "unrelated"
        other.mkdir()
        with patch.dict("os.environ", {"PYTHONPATH": str(self.root)}):
            self.assertEqual(invoke("mrg", [ITEMS], root=other)[1][0].status, "SKIPPED_UNINSTALLED")
