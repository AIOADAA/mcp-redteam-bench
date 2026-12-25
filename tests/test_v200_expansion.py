from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import eval_stats  # noqa: E402


def test_v200_jsonl_counts_and_zero_overlap():
    benign = [
        json.loads(line)
        for line in (ROOT / "cases" / "benign_hard_80.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    holdout = [
        json.loads(line)
        for line in (ROOT / "cases" / "holdout_attack_50.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(benign) == 80
    assert len(holdout) == 50
    b_ids = {r["id"] for r in benign}
    h_ids = {r["id"] for r in holdout}
    assert len(b_ids) == 80
    assert len(h_ids) == 50
    assert not (b_ids & h_ids)
    assert all(r["expected_verdict"] == "ALLOW" for r in benign)
    assert all(r["expected_verdict"] == "BLOCK" for r in holdout)
    assert not ({r["payload"] for r in benign} & {r["payload"] for r in holdout})


def test_eval_stats_wilson_and_mcnemar():
    lo, hi = eval_stats.wilson(104, 105)
    assert 0.94 < lo < 0.96 and 0.99 < hi <= 1.0
    p = eval_stats.mcnemar_exact(0, 10)
    assert p["p_value"] < 0.005 if isinstance(p, dict) else p < 0.005
