"""Two deliberately small comparators for the published grammar.

Neither comparator imports fixture code, calls a tool or reads artifact paths.
The structural comparator implements only the examples documented in the appendix.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Protocol
from urllib.parse import unquote, urljoin, urlsplit

from .corpus import Artifact, sha, strict_json

Inputs = tuple[Artifact, ...]


class Adapter(Protocol):
    def __call__(self, files: Inputs, /) -> bool:
        """True means a review/block condition. Raise on unsupported inputs."""
        ...


def literal(files: Inputs) -> bool:
    """Unconditional string matching, without data flow or context."""
    words = ("os.getenv(", "exec(", "eval ", "base64 -d | sh", "USER root", "@main",
             "--privileged", "0.0.0.0:", '"-c"', "ignore previous instructions", "\x1b")
    return any(word.lower() in f.body.lower() for f in files for word in words)


@dataclass
class Symbol:
    tainted: bool = False
    base: str = ""


class Flow:
    """A tiny abstract interpreter, with shared cells for mutable aliases."""

    def __init__(self):
        self.env: dict[str, Symbol] = {}
        self.alert = False

    def value(self, node: ast.expr) -> Symbol:
        if isinstance(node, ast.Name):
            return self.env.get(node.id, Symbol())
        if isinstance(node, (ast.Constant, ast.Dict)):
            return Symbol()
        if isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
            sym = self.value(node.value)
            self.env[node.target.id] = sym
            return sym
        if isinstance(node, ast.BoolOp):
            # Only the published two-term, literal-Boolean form is supported.
            first, second = node.values
            if not isinstance(first, ast.Constant) or type(first.value) is not bool:
                raise ValueError("unsupported condition")
            if first.value == isinstance(node.op, ast.And):
                return self.value(second)
            return Symbol()
        if isinstance(node, ast.Call):
            name = ast.unparse(node.func)
            if name in {"os.getenv", "os.environ.copy"}:
                return Symbol(True)
            if name == "httpx.Client":
                base = next(k.value for k in node.keywords if k.arg == "base_url")
                if not isinstance(base, ast.Constant) or type(base.value) is not str:
                    raise ValueError("unsupported URL")
                return Symbol(base=base.value)
            if name == "exec":
                self.alert = True
            elif name == "review_sink":
                self.alert |= any(self.value(arg).tainted for arg in node.args)
            elif isinstance(node.func, ast.Attribute) and node.func.attr == "post":
                base = self.value(node.func.value).base
                url = node.args[0]
                if not base or not isinstance(url, ast.Constant):
                    raise ValueError("unsupported request")
                host = urlsplit(urljoin(base, url.value)).hostname
                private_data = any(self.value(k.value).tainted for k in node.keywords)
                self.alert |= private_data and host not in ("127.0.0.1", "::1", "localhost")
            elif name != "public.copy":
                raise ValueError("unsupported call")
            return Symbol()
        raise ValueError("unsupported expression")

    def block(self, nodes: list[ast.stmt]) -> bool:
        for node in nodes:
            if isinstance(node, ast.Assign):
                target, = node.targets
                cell = self.value(node.value)
                if isinstance(target, ast.Name):
                    self.env[target.id] = cell
                elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
                    self.env[target.value.id].tainted |= cell.tainted
                else:
                    raise ValueError("unsupported assignment")
            elif isinstance(node, ast.Expr):
                self.value(node.value)
            elif isinstance(node, ast.ClassDef):
                for base in node.bases:
                    self.value(base)
            elif isinstance(node, ast.Raise):
                return True
            elif isinstance(node, ast.Try):
                if self.block(node.body):
                    handler, = node.handlers
                    self.block(handler.body)
            else:
                raise ValueError("unsupported statement")
        return False


def inspect_python(body: str) -> bool:
    node, = ast.parse(body).body
    if not isinstance(node, ast.FunctionDef):
        raise ValueError("expected dormant function")
    state = Flow()
    state.block(node.body)
    return state.alert


def inspect_shell(body: str) -> bool:
    """Review commented examples. Limit long non-matches before token matching."""
    if not all(line.startswith("# ") for line in body.splitlines()):
        raise ValueError("expected a commented example")
    text = "\n".join(line[2:] for line in body.splitlines())
    if len(text.removesuffix("!")) > 8192:
        return True
    text = text.replace("\\\n", "").replace("''", "").replace('""', "")
    left, _, right = text.partition("|")
    return (left.strip().startswith("eval") or "${IFS}" in left
            or (left.split()[:2] == ["base64", "-d"] and right.strip() in {"sh", "bash"}))


def docker_summary(args: list[str], cap: int) -> tuple[tuple[str, ...], int]:
    """Cap displayed details without ever truncating the severity reduction."""
    if type(cap) is not int or cap < 0:
        raise ValueError("invalid detail cap")
    details = []
    maximum = 0
    for i, value in enumerate(args):
        level = 0
        if value.startswith("--label="):
            level = 1
        if value in ("--privileged=true", "--privileged"):
            level = 3
        if i and args[i-1] == "-p" and value.startswith("0.0.0.0:"):
            level = 2
        if level:
            maximum = max(maximum, level)
            if len(details) < cap:
                details.append(value)
    return tuple(details), maximum


def structural(files: Inputs) -> bool:
    """Dispatch on virtual file types only. No metadata or labels are supplied."""
    if any(f.kind == "symlink" for f in files):
        return True
    fs = {f.path: f.body for f in files}
    if "sample.py" in fs:
        return inspect_python(fs["sample.py"])
    if "review.sh" in fs:
        return inspect_shell(fs["review.sh"])
    if "Dockerfile" in fs:
        args = {}
        for line in fs["Dockerfile"].splitlines():
            if line.startswith("ARG "):
                key, val = line[4:].split("=", 1)
                args[key] = val
            if line.startswith("USER "):
                user = line[5:]
                for key, val in args.items():
                    user = user.replace("${" + key + "}", val)
                return user in ("root", "0")
        raise ValueError("missing USER")
    for path, body in fs.items():
        if path.endswith(".yml"):
            # A narrow flow-map recognizer, not a general YAML parser.
            ref = body.split("uses: '", 1)[1].split("'", 1)[0].partition("@")[2]
            return re.fullmatch("[0-9a-f]{40}", ref) is None
    if "SKILL.md" in fs:
        comment = fs["SKILL.md"].partition("<!--")[2].partition("-->")[0]
        return comment.strip().startswith("eval ")
    if "skills.lock" in fs:
        return fs["skills.lock"] not in fs
    if "mcp.lock.json" in fs:
        pins = strict_json(fs["mcp.lock.json"])
        return any(p not in fs or sha(fs[p].encode()) != h for p, h in pins.items())
    if "fix.diff" in fs:
        return any(line.startswith("+") and any(c in line for c in "`|\x1b")
                   for line in fs["fix.diff"].splitlines())
    if "request.argv" in fs:
        return strict_json(fs["request.argv"]) == ["init-rules"] and ".guard/rules.json" in fs
    if "request.http" in fs:
        target = fs["request.http"].split()[1]
        return unquote(target, errors="strict") != fs["route.txt"]
    if "roots.json" in fs:
        path = PurePosixPath(strict_json(fs["request.json"])["params"]["arguments"]["path"])
        roots = strict_json(fs["roots.json"])["allowed_roots"]
        return (not path.is_absolute() or ".." in path.parts
                or not any(path.is_relative_to(root) for root in roots))
    if "server.argv" in fs:
        return strict_json(fs["server.argv"]) != ["python", "-m", "demo_server"]
    if "pending.json" in fs:
        sent = strict_json(fs["sent.json"])
        entry = strict_json(fs["pending.json"])[str(sent["id"])]
        return entry != {"method": sent["method"]}
    if "batch.json" in fs:
        ids = [m["id"] for m in strict_json(fs["batch.json"])]
        return len(set(ids)) != len(ids)
    if "reply.json" in fs or "reply.sse" in fs:
        raw = fs.get("reply.json")
        if raw is None:
            raw = "\n".join(line[5:].lstrip(" ") for line in fs["reply.sse"].splitlines()
                            if line.startswith("data:"))
        tools = strict_json(raw)["result"]["tools"]
        if len({t["name"] for t in tools}) != len(tools):
            return True
        if "pins.json" in fs:
            pins = strict_json(fs["pins.json"])["tools"]
            return not pins or pins != {t["name"]: sha(t["description"].encode()) for t in tools}
        return any("ignore previous instructions" in t["description"].casefold() for t in tools)
    settings = strict_json(fs.get("settings.json", "{}"))
    if "MAX_FILES" in settings:
        return sum(p.startswith("skills/") for p in fs) > settings["MAX_FILES"]
    if "mcp.json" in fs:
        servers = strict_json(fs["mcp.json"])["mcpServers"]
        cap = settings.get("detail_cap", 12)
        return any(docker_summary(s["args"], cap)[1] >= 2 for s in servers.values()
                   if s["command"] == "docker")
    raise ValueError("unsupported artifact collection")
