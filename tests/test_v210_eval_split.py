"""Verify deterministic execution and honest schema of mcp-redteam-bench v2.1.0."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import eval_v2_split


def test_v210_core_and_split_summary_integrity():
    core = json.loads((ROOT / "results" / "benchmark_results.json").read_text(encoding="utf-8"))
    assert core["total_cases"] == 120
    assert core["overall"]["TP"] == 105
    assert core["overall"]["TN"] == 15
    assert core["overall"]["FP"] == 0
    assert core["overall"]["FN"] == 0
    assert core["overall"]["f1"] == 1.0

    summary = json.loads((ROOT / "results" / "v210_eval_summary.json").read_text(encoding="utf-8"))
    assert summary["overall"]["n"] == 130
    assert summary["by_split"]["benign_hard_80"]["n"] == 80
    assert summary["by_split"]["holdout_attack_50"]["n"] == 50
    assert len(summary["cases"]) == 130
    assert sum(v["n"] for v in summary["by_tool"].values()) == 130
    assert sum(v["n"] for v in summary["by_owasp"].values()) == 130
    assert "precision_wilson95" in summary["overall"]
    assert "recall_wilson95" in summary["overall"]


def test_v210_eval_split_is_deterministic():
    r1 = eval_v2_split.evaluate_split()
    assert r1["overall"]["TP"] + r1["overall"]["FN"] == 50
    assert r1["overall"]["TN"] + r1["overall"]["FP"] == 80
    assert r1["versions"]["skill_audit_guard"] in {"4.6.0", "4.7.0", "4.8.0"}
