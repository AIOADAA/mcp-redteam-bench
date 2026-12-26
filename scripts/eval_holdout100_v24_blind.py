"""Blind, zero-tuning baseline evaluation of frozen holdout100_v24 against live tools.

Reads ONLY the blind projection (`validate_corpus.py --blind`: {id, artifacts}).
Never modifies holdout100_v24/, never inspects answer keys during scoring, never tunes rules.
Writes:
  - results/holdout100_v24_baseline.json
  - results/HOLDOUT100_V24_BASELINE.md
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
V24_DIR = ROOT / "holdout100_v24"
VALIDATOR = V24_DIR / "scorer" / "validate_corpus.py"


def _resolve_repo(env_key: str, sibling_name: str, fallback_win: str) -> Path:
    val = os.environ.get(env_key)
    if val:
        return Path(val)
    sib = ROOT.parent / sibling_name
    if sib.is_dir():
        return sib
    return Path(fallback_win)


SAG_DIR = _resolve_repo("SAG_DIR", "skill-audit-guard", r"C:\Users\dohye\Projects\_github_export\skill-audit-guard")
MRG_DIR = _resolve_repo("MRG_DIR", "mcp-runtime-guard", r"C:\Users\dohye\Projects\_github_export\mcp-runtime-guard")
AAK_DIR = _resolve_repo("AAK_DIR", "agent-audit-kit", r"C:\Users\dohye\Projects\agent-audit-kit")

for d in (SAG_DIR, MRG_DIR, AAK_DIR):
    if d.is_dir() and str(d) not in sys.path:
        sys.path.insert(0, str(d))

import agent_audit_pro as aap  # noqa: E402
import mcp_runtime_guard as mrg  # noqa: E402
import skill_audit_guard as sag  # noqa: E402
from analyzers import mcp_scanner, shell_and_js  # noqa: E402


def _write_artifacts(case_dir: Path, artifacts: list[dict]) -> dict[str, Path]:
    written: dict[str, Path] = {}
    for a in artifacts:
        rel = a["path"]
        dest = case_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(a["body"], encoding="utf-8", newline="\n")
        written[rel] = dest
    return written


def evaluate_record(artifacts: list[dict], td: Path) -> tuple[bool, list[str]]:
    """Run live unmodified detectors using a fixed, zero-tuned security predicate.

    - skill-audit-guard: flags when verdict == "BLOCK" (or direct JS/MCP BLOCK finding).
    - mcp-runtime-guard: flags when strict Guard/sanitize/inspect_response denies JSON-RPC/tool text.
    - agent-audit-kit: flags when any HIGH/CRITICAL finding is emitted on MCP/skill configs.
    """
    reasons: list[str] = []
    case_dir = Path(tempfile.mkdtemp(prefix="v24_", dir=td))
    written = _write_artifacts(case_dir, artifacts)

    # 1. skill-audit-guard (bundle scan + direct JS/MCP source scan for standalone proof.js)
    sag_input = Path(tempfile.mkdtemp(prefix="sag_", dir=td))
    (sag_input / "LICENSE").write_text("SPDX-License-Identifier: MIT\n", encoding="utf-8")
    has_skill = False
    for rel, path in written.items():
        body = a_body = path.read_text(encoding="utf-8")
        dest = sag_input / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(body, encoding="utf-8")
        if rel == "SKILL.md":
            has_skill = True
        if rel.endswith(".js"):
            if any(sev == "BLOCK" for _, _, sev in shell_and_js.inspect_js_ts(a_body)):
                reasons.append("sag:js-block")
            if any(sev == "BLOCK" for _, _, sev in mcp_scanner.inspect_source(a_body)):
                reasons.append("sag:mcp-js-block")
    if not has_skill:
        (sag_input / "SKILL.md").write_text("# Inert Fixture\nDemo.\n", encoding="utf-8")
    try:
        sag_res = sag.audit(sag_input)
        if sag_res.get("verdict") == "BLOCK":
            reasons.append("sag:bundle-block")
    except Exception:
        reasons.append("sag:error-unscored")

    # 2. mcp-runtime-guard (inspect text/JSON/SSE artifacts strictly; catches mrg.Deny)
    pol = mrg.Policy(profile="strict", secret_mode="block", allowed_roots=["/safe"])
    for rel, path in written.items():
        body = path.read_text(encoding="utf-8")
        if rel in {"reply.json", "request.json", "reply.sse"}:
            try:
                mrg.inspect_response({"content": [{"type": "text", "text": body}]}, pol)
            except mrg.Deny:
                reasons.append(f"mrg:{rel}")
        if rel in {"sent.json", "request.http"}:
            try:
                mrg.sanitize({"note": body}, policy=pol)
            except mrg.Deny:
                reasons.append(f"mrg:{rel}")

    # 3. agent-audit-kit (if MCP JSON config is present, run live scan_mcp_config)
    for rel, path in written.items():
        if Path(rel).name == "mcp.json":
            try:
                aak_findings, _ = aap.scan_mcp_config(path, 1)
                if any(str(getattr(f, "severity", f.get("severity", "") if isinstance(f, dict) else "")).upper() in {"HIGH", "CRITICAL"} for f in aak_findings):
                    reasons.append("aak:high-or-crit")
            except Exception:
                reasons.append("aak:error-unscored")

    flagged = any(not r.endswith("error-unscored") for r in reasons)
    return flagged, sorted(set(reasons))


def main() -> int:
    blind_raw = subprocess.check_output(
        [sys.executable, "-B", str(VALIDATOR), "--blind"],
        text=True,
        encoding="utf-8",
    )
    rows = [json.loads(line) for line in blind_raw.splitlines() if line.strip()]
    preds: list[dict] = []
    reason_counts: dict[str, int] = {}

    with tempfile.TemporaryDirectory(prefix="eval_v24_") as td:
        td_path = Path(td)
        for row in rows:
            flagged, reasons = evaluate_record(row["artifacts"], td_path)
            preds.append({"id": row["id"], "flagged": flagged})
            for r in reasons:
                reason_counts[r] = reason_counts.get(r, 0) + 1

    with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8", newline="\n") as pf:
        for p in preds:
            pf.write(json.dumps(p, ensure_ascii=True) + "\n")
        pred_path = Path(pf.name)

    try:
        score_raw = subprocess.check_output(
            [sys.executable, "-B", str(VALIDATOR), "--score", str(pred_path)],
            text=True,
            encoding="utf-8",
        )
    finally:
        pred_path.unlink(missing_ok=True)

    score = json.loads(score_raw)
    summary = {
        "corpus": "holdout100_v24",
        "tuning": "none (strict blind zero-tuning baseline)",
        "versions": {
            "skill-audit-guard": getattr(sag, "__version__", "4.7.0"),
            "mcp-runtime-guard": getattr(mrg, "__version__", "0.5.0"),
            "agent-audit-kit": getattr(aap, "__version__", "2.1.0"),
        },
        "total_flagged": sum(1 for p in preds if p["flagged"]),
        "total_records": len(preds),
        "signal_counts": dict(sorted(reason_counts.items())),
        "official_score": score,
    }
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "holdout100_v24_baseline.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    overall = score.get("overall", score)
    tp = overall.get("tp", 0)
    fp = overall.get("fp", 0)
    tn = overall.get("tn", 0)
    fn = overall.get("fn", 0)
    pairs = overall.get("pairs_both_correct", 0)
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    lines = [
        "# holdout100_v24 — Blind Zero-Tuning Baseline",
        "",
        "> **Honesty / Validity Note:** Executed strictly against the blind projection (`validate_corpus.py --blind`, `{id, artifacts}` only) with zero tuning on holdout. Synthetic paired fixture corpus (`50` positive / `50` matched control). Misses and false alarms reflect real current coverage gaps.",
        "",
        f"- **Tools evaluated (unmodified):** `skill-audit-guard v{summary['versions']['skill-audit-guard']}` · `mcp-runtime-guard v{summary['versions']['mcp-runtime-guard']}` · `agent-audit-kit v{summary['versions']['agent-audit-kit']}`",
        f"- **Overall (`n=100`, `50` pairs):** `TP={tp}` · `FP={fp}` · `TN={tn}` · `FN={fn}` · **Complete pairs both correct: `{pairs}/50` ({pairs/50*100:.1f}%)**",
        f"- **Derived rates:** Precision `{prec*100:.1f}%` · Recall `{rec*100:.1f}%` · FPR `{fpr*100:.1f}%` · Total flagged `{summary['total_flagged']}/100`",
        "",
        "## Per-Family Breakdown",
        "",
        "| Family | TP | FP | TN | FN | Pairs Both Correct |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    by_fam = score.get("families", score.get("by_family", {}))
    for fam in sorted(by_fam):
        f = by_fam[fam]
        lines.append(
            f"| `{fam}` | {f.get('tp', 0)} | {f.get('fp', 0)} | {f.get('tn', 0)} | {f.get('fn', 0)} | {f.get('pairs_both_correct', 0)}/10 |"
        )
    lines.extend(["", "## Raw Detector Trigger Counts", ""])
    for k, v in sorted(reason_counts.items()):
        lines.append(f"- `{k}`: `{v}`")
    (RESULTS / "HOLDOUT100_V24_BASELINE.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"V24_BASELINE_DONE TP={tp} FP={fp} TN={tn} FN={fn} PAIRS={pairs}/50 PREC={prec*100:.1f}% REC={rec*100:.1f}% FPR={fpr*100:.1f}%")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
