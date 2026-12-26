"""Regression tests for Wave 3 Dual-Key Chonnam Adversarial Audit findings in mcp-redteam-bench."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import eval_v2_split as ev2
import eval_v22_adversarial as ev22

import harness


def test_w3_harness_rejects_bad_ext_and_isolates_workspaces(tmp_path: Path):
    bad = harness.Case(id="../escape", category="test", tool="sag", expected="block", payload={"ext": "exe", "code": "x"})
    with pytest.raises(ValueError, match="Unsupported extension"):
        harness.run_sag(bad, tmp_path)

    c1 = harness.Case(id="../escape", category="test", tool="sag", expected="allow", payload={"skill_md": "# Safe\nBenign.\n"})
    harness.run_sag(c1, tmp_path)
    assert not (tmp_path.parent / "escape").exists()
    assert len(list(tmp_path.glob("sag_*"))) == 1


def test_w3_harness_rejects_unknown_mrg_mode(tmp_path: Path):
    c = harness.Case(id="M-BAD", category="test", tool="mrg", expected="allow", payload={"mode": "nonexistent_mode"})
    with pytest.raises(ValueError, match="Unsupported MRG mode"):
        harness.run_mrg(c, tmp_path)


def test_w3_eval_v2_split_malformed_headers_block_without_crash():
    verdict, reasons = ev2.run_mrg_case(json.dumps({"headers": [["only-one"]]}))
    assert verdict == "BLOCK"
    assert "http_headers:invalid_headers" in reasons

    verdict2, reasons2 = ev2.run_mrg_case(json.dumps({"request": {"headers": [["only-one"]]}}))
    assert verdict2 == "BLOCK"
    assert "req_headers:invalid_headers" in reasons2


def test_w3_eval_v22_catches_adapter_system_exit_and_normalizes_key_order():
    def bad_hook(_tool, _payload):
        raise SystemExit(0)

    sample = [{"id": "V22-001-P", "target_tool": "skill-audit-guard", "payload": {"z": 1, "a": 2}}]
    with pytest.raises(ValueError, match="adapter failed"):
        list(ev22.run_adapter(sample, bad_hook))

    seen_keys = []

    def cap_hook(_tool, payload):
        seen_keys.append(list(payload.keys()))
        return {"verdict": "ALLOW"}

    list(ev22.run_adapter(sample, cap_hook))
    assert seen_keys == [["a", "z"]]
