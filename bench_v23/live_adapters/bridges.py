"""Trusted scanner bindings. No artifact supplies a command, import or policy hook."""
from __future__ import annotations

from contextlib import redirect_stdout
from importlib import import_module, metadata, util
from io import StringIO
from pathlib import Path
import re
import sys
import tempfile
import tomllib

from .core import (COMPONENTS, TOOL_NAMES, Artifact, Decision, Hit, SHA, check_tree,
                   digest, strict_json)

CONFIG = {"mcp.json", "mcp_config.json", "claude_desktop_config.json", "cline_mcp_settings.json",
          "mcp_settings.json", "windsurf_mcp_config.json"}
MGA_LEVELS = {"IMDS": "critical", "HARDCODED_SECRET": "critical", "TOOL_RUG_PULL": "high",
              "UNPINNED_NPX": "high", "UNPINNED_UVX": "high", "PLAINTEXT_HTTP": "high",
              "SR-09": "high", "ADDED": "medium", "REMOVED": "medium",
              "MODIFIED": "medium", "LOCK_CHANGED": "high"}
KNOWN_RULE = re.compile(r"(?:SR-\d{1,4}|SAG-(?:[A-Z]{2,12}-)?\d{1,4}|ASI\d\d|MRG-BLOCK)")


class Absent(Exception):
    """No requested sibling found. A broken installation is an error instead."""


class Unsupported(Exception):
    """The engine cannot inspect this artifact shape."""


def is_config(path):
    return Path(path).name.lower() in CONFIG


def policy_file(path):
    return is_config(path) or "skills" in path.casefold().split("/") or Path(path).name == "SKILL.md"


def _hit(row, levels=None):
    if not isinstance(row, dict):
        raise ValueError("invalid finding")
    rule = row.get("rule_id") or row.get("rule") or row.get("id")
    if type(rule) is not str or not rule.strip():
        raise ValueError("missing rule")
    level = levels[rule] if levels is not None else row["severity"].lower()
    # Unknown identifiers may be excerpts or credentials. Emit opaque stable IDs.
    if rule not in MGA_LEVELS and not KNOWN_RULE.fullmatch(rule):
        rule = "rule-" + digest(rule.encode())[:16]
    line = row.get("line", row.get("start_line"))
    return Hit(rule, level, 0 if line is None else line)


def findings(rows, levels=None):
    if type(rows) is not list or len(rows) > 10000:
        raise ValueError("unrecognized findings")
    hits = tuple(_hit(row, levels) for row in rows)
    return Decision("SCORED", bool(hits), hits)


def _write(root, items):
    check_tree(a.path for a in items)
    for a in items:
        if a.kind != "file":
            raise Unsupported
        dest = root / a.path
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("xb") as stream:
            stream.write(a.body.encode())


def _sag_rows(doc):
    if isinstance(doc, list):
        if not doc:
            raise ValueError("ambiguous empty report")
        # A list of per-unit documents must never be interpreted as findings.
        if any(isinstance(x, dict) and "findings" in x for x in doc):
            return [r for unit in doc for r in _sag_rows(unit)]
        return doc
    if type(doc) is not dict:
        raise ValueError("unrecognized scan")
    for obj in (doc, doc.get("summary", {})):
        if (not isinstance(obj, dict) or any(obj.get(k) for k in (
                "errors", "error", "scan_errors", "error_count", "skipped", "truncated",
                "incomplete", "scan_error")) or obj.get("complete") is False
                or obj.get("success") is False or str(obj.get("status", "")).lower()
                in {"error", "failed", "skipped", "partial", "incomplete"}):
            raise ValueError("incomplete scan")
        for key in ("scanned_files", "files_scanned", "units_scanned", "scanned"):
            if obj.get(key) == 0:
                raise ValueError("no scanned files")
    containers = [k for k in ("results", "units", "reports", "scans") if k in doc]
    if containers:
        units = doc[containers[0]]
        if len(containers) != 1 or type(units) is not list or not units:
            raise ValueError("ambiguous scan")
        rows = [r for unit in units for r in _sag_rows(unit)]
        if "findings" in doc:
            top = doc.get("findings")
            if type(top) is not list:
                raise ValueError("missing findings")
            rows = [*top, *rows]
    else:
        rows = doc.get("findings")
    if type(rows) is not list:
        raise ValueError("missing findings")
    if not rows:
        for obj in (doc, doc.get("summary", {})):
            if (obj.get("blocked") or obj.get("total_findings") or obj.get("findings_count")
                    or any(str(obj.get(k, "")).upper() in {"BLOCK", "BLOCKED", "DENY", "FAIL"}
                           for k in ("status", "verdict", "decision"))):
                raise ValueError("inconsistent empty findings")
    return rows


def sag_fixture(items):
    """A virtual protocol transcript is outside the static scanner contract."""
    virtual = {"settings.json", "mcp.lock.json", "batch.json", "reply.json", "sent.json",
               "request.json", "roots.json", "pending.json"}
    return not any(a.path.endswith((".argv", ".sse", ".http", ".diff", ".lock"))
                   or a.path in virtual for a in items)


def scan_sag(main, items):
    with tempfile.TemporaryDirectory() as name:
        _write(Path(name), items)
        saved = sys.argv
        buf = StringIO()
        try:
            sys.argv = ["skill-audit-guard", name, "--format", "json"]
            with redirect_stdout(buf):
                try:
                    code = main()
                except SystemExit as exc:
                    code = exc.code
        finally:
            sys.argv = saved
        if code is not None and (type(code) is not int or code != 0):
            raise ValueError("scan did not complete")
        doc = strict_json(buf.getvalue())
        return findings(_sag_rows(doc))


def scan_passes(mods, items):
    ast_pass, shell_pass = mods
    diagnostics, rows = [], []
    for a in items:
        ext = Path(a.path).suffix.lower()
        if ext in {".py", ".pyw"}:
            fn = ast_pass.analyze
        elif ext in {".md", ".mdx", ".markdown", ".yml", ".yaml", ".sh", ".bash",
                     ".zsh", ".ksh", ".dash", ".command", ".fish"}:
            fn = shell_pass.scan
        else:
            raise Unsupported
        rows.extend(fn(a.body, a.path, diagnostics=diagnostics))
    if diagnostics:
        raise ValueError("incomplete analysis")
    return findings(rows)


def scan_aak(module, items):
    if not all(is_config(a.path) for a in items):
        raise Unsupported
    return findings(module.audit_configs([module.loads_config(a.body) for a in items]))


def scan_mga(module, items, before):
    """Benchmark lock or policy check. Hook mode compares only staged names with HEAD."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        lock = next((a for a in items if a.path == "mcp.lock.json"), None)
        if before is not None:
            scope = sorted({a.path for a in (*before, *items)})
            _write(root, before)
            temp_lock = ".agent-sec-baseline.json"
            if temp_lock in scope:
                raise ValueError("reserved lock")
            module.init_lock(scope, lock=temp_lock, root=root)
            for a in before:
                (root / a.path).unlink()
            _write(root, items)
            hits = module.check_drift(temp_lock, paths=scope, root=root)
        elif lock:
            data = strict_json(lock.body)
            if type(data) is not dict or not data:
                raise ValueError("invalid lock")
            if all(isinstance(v, str) and SHA.fullmatch(v) for v in data.values()):
                check_tree(data.keys())
                scope = sorted(set(data) | {a.path for a in items if a != lock})
                data = {"version": 1, "paths": scope,
                        "files": {p: {"sha256": h} for p, h in data.items()}}
            check_tree(data["files"])
            for p in data["paths"]:
                check_tree([p])
            if any(not any(a.path == p or a.path.startswith(p + "/") for p in data["paths"])
                   for a in items if a != lock):
                raise ValueError("uncovered target")
            _write(root, items)
            hits = module.check_drift(data, root=root)
        else:
            if not all(policy_file(a.path) for a in items):
                raise Unsupported
            _write(root, items)
            names = sorted(a.path for a in items)
            baseline = module.init_lock(names, root=root)
            hits = module.check_drift(baseline, paths=names, root=root)
        return findings(hits, MGA_LEVELS)


def scan_stream(module, items):
    """Exercise the in-memory transport layer only, never spawn the proxy."""
    files = {a.path: a.body.encode() for a in items}
    guard = module.Guard({"hosts": ["local.invalid"], "origins": ["https://ui.invalid"]})
    if files.keys() in ({"batch.json"}, {"request.json"}, {"reply.json"}):
        decisions = [guard.inspect_json(next(iter(files.values())))]
    elif files.keys() == {"sent.json", "reply.json"}:
        decisions = [guard.inspect_json(files[p]) for p in ("sent.json", "reply.json")]
    elif files.keys() in ({"sent.json", "reply.sse"}, {"reply.sse"}):
        decisions = []
        if "sent.json" in files:
            decisions.append(guard.inspect_json(files["sent.json"]))
        stream = guard.sse()
        decisions.extend(stream.feed(files["reply.sse"]))
        if not any(d.verdict == "BLOCK" for d in decisions):
            decisions.extend(stream.finish())
        if not decisions:
            raise ValueError("no complete event")
    else:
        raise Unsupported
    if any(d.verdict not in {"BLOCK", "ALLOW"} or d.reason == "invalid_policy"
           for d in decisions):
        raise ValueError("invalid transport decision")
    denied = any(d.verdict == "BLOCK" for d in decisions)
    return Decision("SCORED", denied, (Hit("MRG-BLOCK", "high"),) if denied else ())


def _available(names, root=None):
    for name in names:
        if "." in name:
            parent = util.find_spec(name.partition(".")[0])
            if parent is None or parent.submodule_search_locations is None:
                continue
        try:
            spec = util.find_spec(name)
        except ModuleNotFoundError as exc:
            if exc.name == name.partition(".")[0]:
                continue
            raise
        if spec:
            if root and (not spec.origin or not Path(spec.origin).resolve().is_relative_to(root)):
                continue
            return import_module(name)
    return None


def _entry(spec, root):
    name, sep, func = spec.partition(":")
    if not sep or not name.replace(".", "_").isidentifier() or not func.isidentifier():
        raise ValueError("unsupported entry point")
    return getattr(_available([name], root), func)


def resolve(tool, root=None):
    """Return (engine, measured version). Never infer versions from fixture data."""
    if root:
        sys.path.insert(0, root)
        if (Path(root) / "src").is_dir():
            sys.path.insert(1, str(Path(root) / "src"))
    if tool in COMPONENTS:
        modules = {"sag-passes": ("ast_taint_analyzer", "sr09_shell_comment_guard"),
                   "aak-config": ("aak_http_sse_auditor",),
                   "mrg-stream": ("sse_http_proxy_ref",)}[tool]
        parts = [_available([n], root) for n in modules]
        if all(m is None for m in parts):
            raise Absent
        if any(m is None for m in parts):
            raise ValueError("partial component")
        return (parts if len(parts) > 1 else parts[0]), getattr(parts[0], "VERSION", None)

    project = {}
    if root and (Path(root) / "pyproject.toml").is_file():
        project = tomllib.loads((Path(root) / "pyproject.toml").read_text("utf-8")).get("project", {})
        if project.get("name", "").replace("_", "-").lower() != TOOL_NAMES[tool]:
            project = {}
    try:
        dist = metadata.distribution(TOOL_NAMES[tool]) if not root else None
    except metadata.PackageNotFoundError:
        dist = None
    version = dist.version if dist else project.get("version")
    if tool == "sag":
        entry = project.get("scripts", {}).get(TOOL_NAMES[tool])
        if dist:
            entry = next((p.value for p in dist.entry_points if p.group == "console_scripts"
                          and p.name == TOOL_NAMES[tool]), entry)
        if entry:
            return _entry(entry, root), version

    names = {"sag": ("skill_audit_guard", "scan_skill") if project or dist else ("skill_audit_guard",),
             "mrg": ("mcp_runtime_guard",), "aak": ("agent_audit_pro", "agent_audit_kit"),
             "mga": ("mcp_guard_action",)}[tool]
    base = _available(names, root)
    if base is None:
        if dist or project:
            raise ValueError("broken installation")
        raise Absent
    version = version or getattr(base, "__version__", None) or getattr(base, "VERSION", None)
    if tool == "aak":
        base = (base if hasattr(base, "audit_configs") and hasattr(base, "loads_config") else
                _available(["aak_http_sse_auditor", "agent_audit_kit.aak_http_sse_auditor"], root))
    elif tool == "mrg" and not hasattr(base, "inspect_artifacts"):
        if not (hasattr(base, "Guard") and hasattr(base.Guard, "inspect_json")):
            base = _available(["mcp_runtime_guard.sse_http_proxy_ref", "sse_http_proxy_ref",
                               "mcp_runtime_guard.http_sse", "mrg_http_sse"], root)
    elif tool == "sag":
        base = getattr(base, "main", None)
    if base is None:
        raise ValueError("installed interface unavailable")
    return base, version


def inspect(tool, engine, items: tuple[Artifact, ...], before=None):
    if any(a.kind != "file" for a in (*items, *(before or ()))):
        raise Unsupported
    if tool == "mga":
        return scan_mga(engine, items, before)
    if tool == "mrg" and hasattr(engine, "inspect_artifacts"):
        # Optional trusted pure policy interface for deployments with stateful cases.
        result = engine.inspect_artifacts({a.path: a.body for a in items})
        if result is NotImplemented:
            raise Unsupported
        if type(result) is not bool:
            raise ValueError("expected a strict block bit")
        return Decision("SCORED", result, (Hit("MRG-BLOCK", "high"),) if result else ())
    return {"sag": scan_sag, "aak": scan_aak, "aak-config": scan_aak,
            "mrg": scan_stream, "mrg-stream": scan_stream, "sag-passes": scan_passes}[tool](
                engine, items)
