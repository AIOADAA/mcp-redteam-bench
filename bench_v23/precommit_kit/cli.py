"""Run offline policy checks against the Git index, with fail-closed reporting."""
from __future__ import annotations

from pathlib import Path
import sys

from live_adapters.bridges import MGA_LEVELS, is_config, policy_file
from live_adapters.core import LEVELS, Parser, canonical, digest, tool_roots
from live_adapters.runner import invoke
from . import index

TOOLS = ("sag", "aak", "mga")
SOURCE = {".py", ".pyw", ".md", ".mdx", ".markdown", ".yml", ".yaml", ".json", ".toml",
          ".sh", ".bash", ".zsh", ".ksh", ".dash", ".command", ".fish", ".ps1", ".bat",
          ".cmd", ".js", ".ts", ".mjs", ".cjs", ".txt", ".rst", ".cfg", ".ini", ".env"}


def applies(tool, change):
    p = Path(change.path)
    if tool == "mga":
        return policy_file(change.path) or p.name == "mcp.lock.json"
    if not change.new:
        return False
    if tool == "aak":
        return is_config(change.path)
    return (p.suffix.lower() in SOURCE or p.name in {"Makefile", "Dockerfile", "Containerfile"}
            or p.name.startswith(".env") or "skills" in p.parts or not p.suffix)


def safe_hit(tool, h):
    # Do not trust free-form rule IDs even when no conventional secret regex matches.
    rule = h.rule if h.rule in MGA_LEVELS else "rule-" + digest(h.rule.encode())[:16]
    return {"tool": tool, "rule": rule, "severity": h.severity, "line": h.line}


def exit_code(report):
    if report["status"] == "ERROR":
        return 2
    if report["status"] == "DRY_RUN":
        return 0
    threshold = report["fail_on"]
    if threshold != "none" and any(LEVELS.index(h["severity"]) >= LEVELS.index(threshold)
                                   for h in report["findings"]):
        return 1
    return 0


def check(args):
    root = index.repo_root()
    tools = args.tool or list(TOOLS)
    if len(set(tools)) != len(tools):
        raise ValueError("duplicate tool")
    roots = tool_roots(args.tool_root, tools, root)
    raw = index.snapshot()
    changes = index.staged(root, raw, args.paths)
    groups = {t: [c for c in changes if applies(t, c)] for t in tools}
    names = {c.path for group in groups.values() for c in group}
    report = {"schema": "agent-sec-hook/v1", "status": "DRY_RUN" if args.dry_run else "COMPLETE",
              "selected": len(changes), "out_of_scope": len(changes)-len(names),
              "fail_on": args.fail_on, "tools": [], "findings": []}
    if not args.dry_run:
        current, previous = index.load([c for c in changes if c.path in names],
                                       {c.path for c in groups.get("mga", [])})
    for tool, group in groups.items():
        row = {"tool": tool, "status": "NOT_APPLICABLE", "count": len(group),
               "files": [index.reference(c.path) for c in group]}
        report["tools"].append(row)
        if not group:
            continue
        if args.dry_run:
            row["status"] = "PLANNED"
            continue
        items = tuple(current[c.path] for c in group if c.new)
        before = tuple(previous.values()) if tool == "mga" else None
        _, (result,) = invoke(tool, [items], root=roots.get(tool), before=before)
        row["status"] = result.status
        if result.status != "SCORED" or (result.blocked and not result.hits):
            report["status"] = "ERROR"
        report["findings"].extend(safe_hit(tool, h) for h in result.hits)
    if not args.dry_run and raw != index.snapshot():
        raise ValueError("index changed during scan")
    return report


def render(report, fmt):
    if fmt == "json":
        return canonical(report).decode()
    if fmt == "sarif":
        results = []
        for h in report["findings"]:
            level = {"low": "note", "medium": "warning"}.get(h["severity"], "error")
            results.append({"ruleId": h["tool"] + "." + h["rule"], "level": level,
                            "message": {"text": "Review staged content in the indicated tool scope."},
                            "properties": h})
        invocation = {"executionSuccessful": report["status"] != "ERROR",
                      "exitCode": exit_code(report),
                      "properties": {k: v for k, v in report.items() if k != "findings"}}
        if report["status"] == "ERROR":
            invocation["toolExecutionNotifications"] = [
                {"level": "error", "message": {"text": "Staged scan incomplete."}}]
        return canonical({"version": "2.1.0",
                          "runs": [{"tool": {"driver": {"name": "agent-sec-hook"}},
                                    "invocations": [invocation], "results": results}]}).decode()
    lines = [f"agent-sec-hook {report['status']}  selected={report['selected']}  "
             f"out_of_scope={report['out_of_scope']}  fail_on={report['fail_on']}"]
    lines += [f"{r['tool']}  {r['status']}  files={r['count']}" for r in report["tools"]]
    lines += [f"{h['tool']}  {h['severity']}  {h['rule']}  line={h['line']}"
              for h in report["findings"]]
    if report["status"] == "ERROR":
        lines.append("Scan incomplete. Check index paths, sizes, encoding and trusted installations.")
    return "\n".join(lines)


def main(argv=None):
    p = Parser(description=__doc__, allow_abbrev=False)
    p.add_argument("--tool", action="append", choices=TOOLS)
    p.add_argument("--tool-root", action="append", default=[], metavar="TOOL=/trusted/repo")
    p.add_argument("--fail-on", choices=(*LEVELS, "none"), default="high")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    p.add_argument("paths", nargs="*", help="optional exact subset of staged paths")
    args = p.parse_args(argv)
    try:
        report = check(args)
    except (Exception, SystemExit):
        report = {"schema": "agent-sec-hook/v1", "status": "ERROR", "fail_on": args.fail_on,
                  "selected": 0, "out_of_scope": 0, "tools": [], "findings": []}
    print(render(report, args.format))
    return exit_code(report)


if __name__ == "__main__":
    raise SystemExit(main())
