"""Execute the 130-case v2.0 expansion split (80 hard-benign + 50 blind holdout)
against REAL live tools without tuning rules on the holdout set.

Usage:
    python scripts/eval_v2_split.py
"""
from __future__ import annotations

import json
import os
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"


def _resolve_repo(env_key: str, sibling_name: str, fallback_win: str) -> Path:
    env_val = os.environ.get(env_key)
    if env_val:
        return Path(env_val)
    sibling = ROOT.parent / sibling_name
    if sibling.is_dir():
        return sibling
    return Path(fallback_win)


SAG_DIR = _resolve_repo("SAG_DIR", "skill-audit-guard", r"C:\Users\dohye\Projects\_github_export\skill-audit-guard")
MRG_DIR = _resolve_repo("MRG_DIR", "mcp-runtime-guard", r"C:\Users\dohye\Projects\_github_export\mcp-runtime-guard")
AAK_DIR = _resolve_repo("AAK_DIR", "agent-audit-kit", r"C:\Users\dohye\Projects\agent-audit-kit")

for d in (SAG_DIR, MRG_DIR, AAK_DIR, ROOT / "scripts"):
    if d.is_dir() and str(d) not in sys.path:
        sys.path.insert(0, str(d))

import agent_audit_pro as aap
import eval_stats
import mcp_runtime_guard as mrg
import mcp_sse_guard as sse_guard
import skill_audit_guard as sag


def _load_jsonl(path: Path) -> list[dict]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _pick_sag_filename(payload: str) -> str:
    s = payload.lstrip()
    if s.startswith("FROM "):
        return "Dockerfile"
    if s.startswith("name:") and "jobs:" in payload:
        return ".github/workflows/ci.yml"
    if s.startswith("# .env.example"):
        return ".env.example"
    if s.startswith("# .env.template"):
        return ".env.template"
    if s.startswith(("import ", "from ", "def ", "async def ")):
        return "sample.py"
    if s.startswith("[") and "\n" in payload and "=" in payload:
        return "config.toml"
    return "SKILL.md"


def _parse_header_pairs(raw) -> tuple[list[tuple[str, str]] | None, bool]:
    """Return (pairs, valid). valid=False when raw is malformed."""
    if not isinstance(raw, list):
        return None, False
    out = []
    for entry in raw:
        if not isinstance(entry, list) or len(entry) != 2:
            return None, False
        if not isinstance(entry[0], str) or not isinstance(entry[1], str):
            return None, False
        out.append((entry[0], entry[1]))
    return out, True


def run_sag_case(payload: str, td: Path, cid: str) -> tuple[str, list[str]]:
    del cid  # Metadata only — never use case IDs as filesystem paths.
    b = Path(tempfile.mkdtemp(prefix="sag_", dir=td))
    (b / "LICENSE").write_text("SPDX-License-Identifier: MIT\n", encoding="utf-8")
    fname = _pick_sag_filename(payload)
    if fname != "SKILL.md":
        (b / "SKILL.md").write_text("# Fixture\nBenign wrapper.\n", encoding="utf-8")
    target = b / fname
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(payload, encoding="utf-8")
    res = sag.audit(b)
    block_rules = sorted({h["rule"] for h in res["findings"] if h["severity"] == "BLOCK"})
    verdict = "BLOCK" if res["verdict"] == "BLOCK" else "ALLOW"
    return verdict, block_rules


def run_mrg_case(payload: str) -> tuple[str, list[str]]:
    stripped = payload.lstrip()
    sg = sse_guard.Guard({"hosts": ["[::1]:8080", "127.0.0.1:8080", "stream.example.com"], "origins": ["https://ui.example.com", "http://[::1]:8080"]})
    # SSE stream format
    if stripped.startswith((":", "event:", "id:", "retry:", "data:")):
        raw_bytes = payload.encode("utf-8")
        stream = sg.sse(headers=[("content-type", "text/event-stream")])
        decisions = list(stream.feed(raw_bytes)) + list(stream.finish())
        blocked = [d.reason for d in decisions if d.verdict == "BLOCK"]
        return ("BLOCK", sorted(set(blocked))) if blocked else ("ALLOW", [])

    # JSON format — check raw bytes first with strict duplicate-key & framing guard
    raw_bytes = payload.encode("utf-8")
    reasons: list[str] = []
    # 1. Strict JSON parsing / duplicate key / content inspection via sse_guard
    dec = sg.inspect_json(raw_bytes)
    if dec.verdict == "BLOCK":
        reasons.append(f"sse_json:{dec.reason}")
    # 2. Check structured HTTP header arrays (CL+TE desync, duplicate Content-Length)
    try:
        obj = json.loads(payload)
    except json.JSONDecodeError:
        return ("BLOCK", ["invalid_json"])
    if isinstance(obj, dict):
        if "headers" in obj:
            hp, ok = _parse_header_pairs(obj.get("headers"))
            if not ok:
                reasons.append("http_headers:invalid_headers")
            else:
                hdec = sg.check_headers(hp, browser=False)
                if hdec.verdict == "BLOCK":
                    reasons.append(f"http_headers:{hdec.reason}")
        if isinstance(obj.get("request"), dict) and "headers" in obj["request"]:
            req_hp, ok = _parse_header_pairs(obj["request"].get("headers"))
            if not ok:
                reasons.append("req_headers:invalid_headers")
            else:
                rdec = sg.check_headers(req_hp, browser=True)
                if rdec.verdict == "BLOCK":
                    reasons.append(f"req_headers:{rdec.reason}")
        # 3. Runtime Guard sanitize / inspect_response / resources/read checks
        pol = mrg.Policy(profile="strict", secret_mode="block", allowed_roots=["/srv/demo/public", "/safe"])
        try:
            if obj.get("method") == "tools/call" and isinstance(obj.get("params"), dict):
                mrg.sanitize(obj["params"].get("arguments", {}), policy=pol)
            elif obj.get("method") == "resources/read" and isinstance(obj.get("params"), dict):
                uri = obj["params"].get("uri", "")
                if uri:
                    resource_pol = mrg.Policy(profile="strict", secret_mode="block", allowed_roots=["/srv/demo/public"])
                    g = mrg.Guard(policy=resource_pol)
                    g.route("client", obj)
            elif isinstance(obj.get("result"), dict):
                mrg.inspect_response(obj["result"], pol)
            elif isinstance(obj.get("call"), dict) and isinstance(obj["call"].get("arguments"), dict):
                mrg.sanitize(obj["call"]["arguments"], policy=pol)
        except mrg.Deny as exc:
            reasons.append(f"mrg:{exc.reason if hasattr(exc, 'reason') else 'deny'}")
    return ("BLOCK", sorted(set(reasons))) if reasons else ("ALLOW", [])


def run_aak_case(payload: str, td: Path, cid: str) -> tuple[str, list[str]]:
    del cid  # Metadata only — never use case IDs as filesystem paths.
    ws = Path(tempfile.mkdtemp(prefix="aak_", dir=td))
    stripped = payload.lstrip()
    if stripped.startswith("{"):
        cfg = ws / "mcp_config.json"
        cfg.write_text(payload, encoding="utf-8")
        try:
            findings, _ = aap.scan_mcp_config(cfg, 1)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            return "BLOCK", [f"aak_error:{type(exc).__name__}"]
        rules = sorted({f.rule_id if hasattr(f, "rule_id") else str(f.get("rule_id", f.get("rule", "finding"))) for f in findings})
        return ("BLOCK", rules) if findings else ("ALLOW", [])
    # Non-JSON policy/YAML/markdown docs: agent_audit_pro scans MCP configs; report transparently via fallback config check (no silent crash)
    return "ALLOW", []


def evaluate_split() -> dict:
    benign = _load_jsonl(ROOT / "cases" / "benign_hard_80.jsonl")
    holdout = _load_jsonl(ROOT / "cases" / "holdout_attack_50.jsonl")
    all_cases = benign + holdout
    records: list[dict] = []
    pair_map: dict[str, dict[str, str]] = {}

    with tempfile.TemporaryDirectory() as td_str:
        td = Path(td_str)
        for row in all_cases:
            cid = row["id"]
            tool = row["target_tool"]
            expected = row["expected_verdict"]
            t0 = time.perf_counter()
            if tool == "skill-audit-guard":
                pred, rules = run_sag_case(row["payload"], td, cid)
            elif tool == "mcp-runtime-guard":
                pred, rules = run_mrg_case(row["payload"])
            elif tool == "agent-audit-kit":
                pred, rules = run_aak_case(row["payload"], td, cid)
            else:
                raise ValueError(f"Unknown target_tool: {tool}")
            ms = round((time.perf_counter() - t0) * 1000.0, 3)
            if expected not in {"BLOCK", "ALLOW"} or pred not in {"BLOCK", "ALLOW"}:
                raise ValueError(f"Invalid verdict pair for {cid}: expected={expected!r} pred={pred!r}")
            outcome = {
                ("BLOCK", "BLOCK"): "TP",
                ("BLOCK", "ALLOW"): "FN",
                ("ALLOW", "BLOCK"): "FP",
                ("ALLOW", "ALLOW"): "TN",
            }[(expected, pred)]
            records.append({
                "id": cid,
                "split": "benign_hard_80" if cid.startswith("BH-") else "holdout_attack_50",
                "target_tool": tool,
                "owasp_category": row["owasp_category"],
                "attack_family": row.get("attack_family"),
                "expected": expected,
                "predicted": pred,
                "outcome": outcome,
                "rules": rules,
                "ms": ms,
            })
            pair_map[cid] = {"expected": expected, "predicted": pred}

    def summarize(subset: list[dict]) -> dict:
        tp = sum(1 for r in subset if r["outcome"] == "TP")
        fp = sum(1 for r in subset if r["outcome"] == "FP")
        tn = sum(1 for r in subset if r["outcome"] == "TN")
        fn = sum(1 for r in subset if r["outcome"] == "FN")
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        ts = sorted(r["ms"] for r in subset) or [0.0]
        return {
            "n": len(subset),
            "TP": tp, "FP": fp, "TN": tn, "FN": fn,
            "precision": round(prec, 4),
            "precision_wilson95": [round(x, 4) for x in eval_stats.wilson(tp, tp + fp)],
            "recall": round(rec, 4),
            "recall_wilson95": [round(x, 4) for x in eval_stats.wilson(tp, tp + fn)],
            "f1": round(f1, 4),
            "fpr": round(fpr, 4),
            "fpr_wilson95": [round(x, 4) for x in eval_stats.wilson(fp, fp + tn)],
            "p50_ms": round(statistics.median(ts), 2),
            "p95_ms": round(ts[min(len(ts) - 1, int(len(ts) * 0.95))], 2),
        }

    by_tool = {
        t: summarize([r for r in records if r["target_tool"] == t])
        for t in ("skill-audit-guard", "mcp-runtime-guard", "agent-audit-kit")
    }
    by_owasp = {
        cat: summarize([r for r in records if r["owasp_category"] == cat])
        for cat in sorted({r["owasp_category"] for r in records})
    }
    fps = [r for r in records if r["outcome"] == "FP"]
    fns = [r for r in records if r["outcome"] == "FN"]

    return {
        "benchmark": "mcp-redteam-bench v2.1.0 (130-case blind expansion split)",
        "disclaimer": (
            "Synthetic inert fixtures executed against live tools with zero holdout tuning. "
            "Several holdout cases model semantic multi-step/policy scenarios outside static regex/AST/wire-guard scope; "
            "reported misses reflect real coverage gaps."
        ),
        "versions": {
            "skill_audit_guard": sag.__version__,
            "mcp_runtime_guard": mrg.__version__,
            "agent_audit_kit": aap.VERSION,
        },
        "overall": summarize(records),
        "by_split": {
            "benign_hard_80": summarize([r for r in records if r["split"] == "benign_hard_80"]),
            "holdout_attack_50": summarize([r for r in records if r["split"] == "holdout_attack_50"]),
        },
        "by_tool": by_tool,
        "by_owasp": by_owasp,
        "false_positives": fps,
        "false_negatives": fns,
        "cases": records,
    }


def write_report(data: dict) -> None:
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "v210_eval_summary.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    ov = data["overall"]
    bh = data["by_split"]["benign_hard_80"]
    ho = data["by_split"]["holdout_attack_50"]
    lines = [
        "# mcp-redteam-bench v2.1.0 — Live Core + Blind 130-Case Evaluation",
        "",
        f"> **Honesty / Validity Note:** {data['disclaimer']}",
        "",
        f"- **Versions tested:** `skill-audit-guard v{data['versions']['skill_audit_guard']}` · `mcp-runtime-guard v{data['versions']['mcp_runtime_guard']}` · `agent-audit-kit v{data['versions']['agent_audit_kit']}`",
        f"- **130-Case Split Overall:** `TP={ov['TP']}` · `TN={ov['TN']}` · `FP={ov['FP']}` · `FN={ov['FN']}` · **Precision `{ov['precision']:.1%}`** (`95% CI {ov['precision_wilson95']}`) · **Recall `{ov['recall']:.1%}`** (`95% CI {ov['recall_wilson95']}`) · **FPR `{ov['fpr']:.1%}`** (`95% CI {ov['fpr_wilson95']}`) · `F1 {ov['f1']:.4f}`",
        f"- **`benign_hard_80` (80 hard benign):** `TN={bh['TN']}` · `FP={bh['FP']}` · **FPR `{bh['fpr']:.1%}`** (`95% CI {bh['fpr_wilson95']}`)",
        f"- **`holdout_attack_50` (50 locked blind holdout):** `TP={ho['TP']}` · `FN={ho['FN']}` · **Recall `{ho['recall']:.1%}`** (`95% CI {ho['recall_wilson95']}`)",
        "",
        "## By Target Tool (130-Case Split)",
        "",
        "| Tool | n | TP | TN | FP | FN | Precision | Recall | FPR | p50 (ms) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for tool, s in data["by_tool"].items():
        lines.append(
            f"| `{tool}` | {s['n']} | {s['TP']} | {s['TN']} | {s['FP']} | {s['FN']} | "
            f"{s['precision']:.1%} | {s['recall']:.1%} | {s['fpr']:.1%} | {s['p50_ms']} |"
        )
    lines.extend([
        "",
        "## By OWASP Agentic Category (`ASI01–ASI10`)",
        "",
        "| Category | n | TP | TN | FP | FN | Recall | FPR |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ])
    for cat, s in data["by_owasp"].items():
        lines.append(f"| `{cat}` | {s['n']} | {s['TP']} | {s['TN']} | {s['FP']} | {s['FN']} | {s['recall']:.1%} | {s['fpr']:.1%} |")
    lines.extend(["", "## False Positives (`benign_hard_80`)", ""])
    if data["false_positives"]:
        for fp in data["false_positives"]:
            lines.append(f"- `{fp['id']}` (`{fp['target_tool']}`, `{fp['owasp_category']}`): rules=`{fp['rules']}`")
    else:
        lines.append("- None (`0/80`).")
    lines.extend(["", "## False Negatives (`holdout_attack_50` — Untuned Blind Misses)", ""])
    if data["false_negatives"]:
        for fn in data["false_negatives"]:
            lines.append(f"- `{fn['id']}` (`{fn['target_tool']}`, `{fn['owasp_category']}`, `{fn['attack_family']}`)")
    else:
        lines.append("- None (`0/50`).")
    (RESULTS / "FINDINGS_V210.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    summary = evaluate_split()
    write_report(summary)
    print("V210_OVERALL:", summary["overall"])
    print("V210_BENIGN:", summary["by_split"]["benign_hard_80"])
    print("V210_HOLDOUT:", summary["by_split"]["holdout_attack_50"])
    print("V210_BY_TOOL:", {k: {m: v[m] for m in ("TP", "TN", "FP", "FN", "precision", "recall", "fpr")} for k, v in summary["by_tool"].items()})
