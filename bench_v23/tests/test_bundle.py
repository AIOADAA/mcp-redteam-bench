from pathlib import Path
import re
import tempfile
import tomllib
import unittest
from zipfile import ZipFile

import verify_manifest as vm
import wheel_backend

ROOT = Path(__file__).resolve().parents[1]


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        (self.root / "a").write_bytes(b"a")
        (self.root / vm.NAME).write_bytes(vm.manifest_bytes(vm.inventory(self.root)))

    def test_good_manifest(self):
        self.assertEqual(vm.verify(self.root), 1)

    def test_tampered_content(self):
        (self.root/"a").write_bytes(b"b")
        with self.assertRaises(ValueError):
            vm.verify(self.root)

    def test_extra_entry(self):
        (self.root/"b").write_bytes(b"a")
        with self.assertRaises(ValueError):
            vm.verify(self.root)

    def test_removed_entry(self):
        (self.root/"a").unlink()
        with self.assertRaises(ValueError):
            vm.verify(self.root)

    def test_symlink_rejected(self):
        (self.root/"b").symlink_to("a")
        with self.assertRaises(ValueError):
            vm.verify(self.root)

    def test_manifest_cannot_self_list(self):
        files = vm.inventory(self.root)
        self.assertNotIn(vm.NAME, files)
        files[vm.NAME] = "a"*64
        (self.root / vm.NAME).write_bytes(vm.manifest_bytes(files))
        with self.assertRaises(ValueError):
            vm.verify(self.root)

    def test_hook_mirror(self):
        self.assertEqual((ROOT/".pre-commit-hooks.yaml").read_bytes(),
                         (ROOT/"precommit_kit"/".pre-commit-hooks.yaml").read_bytes())

    def test_runtime_and_build_requirements(self):
        config = tomllib.loads((ROOT/"pyproject.toml").read_text())
        self.assertEqual(config["project"]["dependencies"], [])
        self.assertEqual(config["build-system"]["requires"], [])
        self.assertEqual(config["project"]["requires-python"], ">=3.11")

    def test_reproducible_wheel(self):
        if not (ROOT / "README.md").exists():
            self.fail("missing README")
        first = self.root/wheel_backend.build_wheel(self.root)
        data = first.read_bytes()
        second = self.root/wheel_backend.build_wheel(self.root)
        self.assertEqual(data, second.read_bytes())
        with ZipFile(first) as z:
            self.assertIsNone(z.testzip())
            self.assertIn("live_adapters/_worker.py", z.namelist())
            self.assertIn("live_adapters/data/fixtures_e2e_60.jsonl", z.namelist())
            self.assertIn("precommit_kit/.pre-commit-hooks.yaml", z.namelist())

    def test_zero_credential_patterns(self):
        patterns = [
            rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", rb"gh[pousr]_[A-Za-z0-9]{30,}",
            rb"github_pat_[A-Za-z0-9_]{30,}", rb"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}",
            rb"AIza[A-Za-z0-9_-]{35}", rb"xox[baprs]-[A-Za-z0-9-]{16,}",
            rb"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----",
            rb"(?i)\bbearer\s+[A-Za-z0-9._~-]{16,}",
            rb"(?i)\b(?:api[_-]?key|secret|access[_-]?token|password)\s*[:=]\s*['\x22][^'\x22\s]{12,}",
            rb"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{10,}",
        ]
        for path in ROOT.rglob("*"):
            if path.is_file() and "__pycache__" not in path.parts and ".git" not in path.parts:
                data = path.read_bytes()
                for i, pattern in enumerate(patterns):
                    self.assertIsNone(re.search(pattern, data), f"credential pattern {i} in {path.name}")
