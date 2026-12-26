"""Real, temporary Git indexes and deliberately noisy scanner contracts."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from live_adapters.core import Decision, Hit, MAX_FILE
from precommit_kit import cli, index

CANARY = "gh" + "p_" + "x"*36
PRIVATE = "noncredential-raw-source-text"


def launch(*args):
    out, err = StringIO(), StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(list(args))
    return code, out.getvalue(), err.getvalue()


class HookTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.repo = self.base / "repo"
        self.repo.mkdir()
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(self.repo)
        self.env = patch.dict(os.environ, {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull})
        self.env.start()
        self.addCleanup(self.env.stop)
        for key in ("GIT_INDEX_FILE", "GIT_WORK_TREE", "GIT_DIR", "GIT_COMMON_DIR"):
            os.environ.pop(key, None)
        self.git("init", "--quiet")
        self.git("config", "core.autocrlf", "false")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "dev@example.invalid")
        self.trusted = self.base / "tools"
        self.trusted.mkdir()

    def git(self, *args):
        return subprocess.run(["git", *args], check=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE).stdout

    def stage(self, name, body="content"):
        path = Path(name)
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(body.encode())
        self.git("add", "--", name)

    def test_unborn_index_and_partial_stage(self):
        self.stage("hello world.py", "staged\r\n")
        Path("hello world.py").write_bytes(b"unstaged")
        self.assertEqual(index.load(index.staged(self.repo, index.snapshot()), set())[0]
                         ["hello world.py"].body, "staged\r\n")

    def test_untracked_file_excluded(self):
        Path("mcp.json").write_text("unstaged")
        code, out, _ = launch("--format", "json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["selected"], 0)

    def test_explicit_path_intersection(self):
        self.stage("a.py")
        self.stage("b.py")
        Path("c.py").write_text("test")
        code, out, _ = launch("--dry-run", "--format", "json", "c.py", "b.py")
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(report["selected"], 1)
        self.assertEqual(report["tools"][0]["files"], [index.reference("b.py")])

    def test_pathspec_literal(self):
        self.stage("a.py")
        self.assertEqual(launch("--dry-run", "*.py")[0], 2)

    def test_leading_dash_name(self):
        self.stage("--help.py")
        code, out, _ = launch("--format", "json", "--dry-run", "--", "--help.py")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["selected"], 1)

    def test_reject_parent(self):
        for path in ("../abc", "x/../x", r"x\..\x", "/tmp/x", r"D:\other"):
            self.assertEqual(launch("--dry-run", path)[0], 2)

    def test_reject_index_link_after_worktree_replacement(self):
        self.stage("sample.py", "target")
        oid = self.git("rev-parse", ":sample.py").decode().strip()
        self.git("update-index", "--cacheinfo", "120000", oid, "sample.py")
        self.assertFalse(Path("sample.py").is_symlink())
        self.assertEqual(launch("--dry-run")[0], 2)

    def test_reject_worktree_link_with_regular_index_blob(self):
        self.stage("file.py")
        Path("file.py").unlink()
        Path("file.py").symlink_to(self.base / "absent")
        self.assertEqual(launch("--dry-run")[0], 2)

    def test_symlink_parent(self):
        self.stage("pkg/file.py")
        Path("pkg").rename("real")
        Path("pkg").symlink_to("real", target_is_directory=True)
        self.assertEqual(launch("--dry-run")[0], 2)

    def test_unsupported_git_mode(self):
        raw = b":000000 160000 " + b"0"*40 + b" " + b"1"*40 + b" A\0sub\0"
        with self.assertRaises(ValueError):
            index.staged(self.repo, raw)

    def test_bad_diff(self):
        for data in [b"truncated", b"path\0", b"bad\0name\0"]:
            with self.assertRaises(ValueError):
                index.staged(self.repo, data)

    def test_conflicting_filenames(self):
        info = b":000000 100644 " + b"0"*40 + b" " + b"1"*40 + b" A\0"
        with self.assertRaises(ValueError):
            index.staged(self.repo, info+b"A.py\0"+info+b"a.py\0")

    def test_deletion_uses_only_prior_blob(self):
        self.stage("mcp.json", "{}")
        self.git("commit", "-qm", "baseline")
        self.git("rm", "-q", "mcp.json")
        paths = index.staged(self.repo, index.snapshot())
        current, before = index.load(paths, {"mcp.json"})
        self.assertFalse(current)
        self.assertEqual(before["mcp.json"].body, "{}")
        self.assertFalse(cli.applies("aak", paths[0]))
        self.assertTrue(cli.applies("mga", paths[0]))

    def test_rename_is_delete_plus_add(self):
        self.stage("skills/a.md")
        self.git("commit", "-qm", "baseline")
        self.git("mv", "skills/a.md", "skills/b.md")
        paths = index.staged(self.repo, index.snapshot())
        self.assertEqual({c.path for c in paths}, {"skills/a.md", "skills/b.md"})
        self.assertEqual(sum(c.new is None for c in paths), 1)

    def test_dry_run_no_blob_or_tool(self):
        self.stage("mcp.json", CANARY)
        with patch.object(index, "load") as load, patch.object(cli, "invoke") as invoke:
            code, out, _ = launch("--dry-run", "--format", "json")
        load.assert_not_called()
        invoke.assert_not_called()
        self.assertEqual(code, 0)
        self.assertEqual([t["status"] for t in json.loads(out)["tools"]], ["PLANNED"]*3)
        self.assertNotIn(CANARY, out)

    def test_unrelated_binary_skipped(self):
        self.stage("art.png", "\0\0")
        code, out, _ = launch("--format", "json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["out_of_scope"], 1)

    def test_text_with_nul_fails_closed(self):
        self.stage("x.py", "\0x")
        self.assertEqual(launch("--fail-on", "none")[0], 2)

    def test_size_limit_before_blob(self):
        change = index.Change("a.py", None, "1"*40)
        header = f"{change.new} blob {MAX_FILE+1}\n".encode()
        with patch.object(index, "git", return_value=header) as git:
            with self.assertRaises(ValueError):
                index.load([change], set())
            self.assertEqual(git.call_count, 1)

    def test_deduplicate_blob_reads(self):
        self.stage("a.py", "first\nsecond")
        self.stage("b.py", "first\nsecond")
        changes = index.staged(self.repo, index.snapshot())
        with patch.object(index, "git", wraps=index.git) as git:
            current, _ = index.load(changes, set())
            self.assertEqual(len(current), 2)
            self.assertEqual(git.call_count, 2)
            self.assertEqual(git.call_args.kwargs["data"].count(b"\n"), 1)

    def test_truncated_batch(self):
        change = index.Change("a.py", None, "a"*40)
        header = f"{change.new} blob 3\n".encode()
        for data in (header+b"ab", header+b"abc\nexcess", b"invalid\n"):
            with patch.object(index, "git", side_effect=[header, data]):
                with self.assertRaises(ValueError):
                    index.load([change], set())

    def test_non_blob_preflight(self):
        change = index.Change("a.py", None, "a"*40)
        header = f"{change.new} tree 3\n".encode()
        with patch.object(index, "git", return_value=header) as git:
            with self.assertRaises(ValueError):
                index.load([change], set())
            self.assertEqual(git.call_count, 1)

    def test_index_mutation_invalidates(self):
        self.stage("file.py")
        with patch.object(index, "snapshot", side_effect=[index.snapshot(), b""]), \
             patch.object(cli, "invoke", return_value=(None, (Decision("SCORED", False),))):
            self.assertEqual(launch()[0], 2)

    def test_missing_tool_is_not_success(self):
        self.stage("file.py")
        code, out, _ = launch("--tool", "sag", "--tool-root", "sag="+str(self.trusted),
                              "--format", "json", "--fail-on", "none")
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["tools"][0]["status"], "SKIPPED_UNINSTALLED")

    def test_root_inside_repository_rejected(self):
        self.stage("file.py")
        self.assertEqual(launch("--tool-root", "sag="+str(self.repo))[0], 2)

    def test_threshold_and_private_reporting(self):
        self.stage(CANARY+".py", PRIVATE)
        hit = Decision("SCORED", True, (Hit(CANARY, "medium", 4),))
        with patch.object(cli, "invoke", return_value=(None, (hit,))):
            for level, expected in [("low", 1), ("medium", 1), ("high", 0), ("critical", 0), ("none", 0)]:
                for fmt in ("json", "text", "sarif"):
                    code, out, err = launch("--format", fmt, "--fail-on", level)
                    self.assertEqual(code, expected)
                    self.assertNotIn(CANARY, out+err)
                    self.assertNotIn(PRIVATE, out+err)
                    self.assertIn("medium", out)

    def test_sarif_tool_failure(self):
        self.stage("x.py")
        with patch.object(cli, "invoke", side_effect=ValueError(PRIVATE)):
            code, out, err = launch("--format", "sarif")
        self.assertEqual(code, 2)
        self.assertNotIn(PRIVATE, out+err)
        body = json.loads(out)
        self.assertEqual(body["version"], "2.1.0")
        self.assertFalse(body["runs"][0]["invocations"][0]["executionSuccessful"])

    def test_invalid_cli_does_not_echo(self):
        buf = StringIO()
        with redirect_stderr(buf), self.assertRaises(SystemExit):
            cli.main(["--fail-on", CANARY])
        self.assertNotIn(CANARY, buf.getvalue())

    def test_noisy_worker_real_git(self):
        self.stage("mcp.json", json.dumps({"servers": {}, "test": PRIVATE}))
        Path("mcp.json").write_text("invalid in worktree")
        (self.trusted / "agent_audit_pro.py").write_text("""import json, os, sys
loads_config = json.loads
def audit_configs(docs):
    source = docs[0]['test']
    os.write(1, source.encode())
    print(source, file=sys.stderr)
    return [dict(rule_id=source, evidence=source, severity='HIGH')]
""")
        code, out, err = launch("--tool", "aak", "--tool-root", "aak="+str(self.trusted),
                                "--format", "sarif")
        self.assertEqual(code, 1)
        self.assertNotIn(PRIVATE, out+err)
        self.assertEqual(json.loads(out)["runs"][0]["results"][0]["level"], "error")

    def test_non_repo_failure(self):
        os.chdir(self.base)
        self.assertEqual(launch("--dry-run")[0], 2)

    def test_cross_tool_scopes(self):
        self.stage("skills/a.md")
        self.stage("config/mcp.json")
        self.stage("module.py")
        code, out, _ = launch("--dry-run", "--format", "json")
        self.assertEqual(code, 0)
        self.assertEqual({t["tool"]: t["count"] for t in json.loads(out)["tools"]},
                         {"sag": 3, "aak": 1, "mga": 2})
