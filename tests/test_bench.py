"""Integrity and regression tests for mcp-redteam-bench."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from corpus import build_corpus  # noqa: E402
from harness import evaluate  # noqa: E402


def test_corpus_size_and_balance() -> None:
    cases = build_corpus()
    assert len(cases) == 120
    assert len({c.id for c in cases}) == 120
    assert sum(1 for c in cases if c.expected == "block") == 105
    assert sum(1 for c in cases if c.expected == "allow") == 15


def test_harness_runs_cleanly_honest_baseline() -> None:
    res = evaluate()
    assert res["total_cases"] == 120
    # Zero false positives on runtime proxy and audit-kit config scanner
    assert res["by_tool"]["mrg"]["FP"] == 0
    assert res["by_tool"]["aak"]["FP"] == 0
    # Honest v4.5.2 baseline: keep known SAG findings visible rather than overfitting
    assert res["overall"]["FP"] <= 2
    assert res["overall"]["f1"] >= 0.96
