"""Strict serialization, virtual files and result invariants shared by all clients."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import stat
import unicodedata
from dataclasses import asdict, dataclass
from pathlib import Path

MAX_FILE = 4 * 1024 * 1024
MAX_TOTAL = 32 * 1024 * 1024
MAX_CASES = 10_000
SHA = re.compile(r"[0-9a-f]{64}")
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}")
LEVELS = ("low", "medium", "high", "critical")
STATES = ("SCORED", "SKIPPED_UNINSTALLED", "SKIPPED_UNSUPPORTED", "ERROR")
TOOL_NAMES = {"sag": "skill-audit-guard", "mrg": "mcp-runtime-guard",
              "aak": "agent-audit-kit", "mga": "mcp-guard-action"}
COMPONENTS = ("sag-passes", "mrg-stream", "aak-config")
TOOLS = (*TOOL_NAMES, *COMPONENTS)


class Parser(argparse.ArgumentParser):
    """argparse normally echoes untrusted command-line values."""
    def error(self, message):
        self.exit(2, "Invalid arguments. See --help.\n")


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, allow_nan=False,
                      separators=(",", ":")).encode("utf-8")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def strict_json(data: bytes | str):
    def pairs(items):
        obj = dict(items)
        if len(obj) != len(items):
            raise ValueError("duplicate JSON field")
        return obj

    def finite(token):
        x = float(token)
        if not math.isfinite(x):
            raise ValueError("nonfinite JSON number")
        return x

    if isinstance(data, bytes):
        data = data.decode("utf-8")
    obj = json.loads(data, object_pairs_hook=pairs, parse_constant=finite, parse_float=finite)
    canonical(obj)  # Reject lone surrogates, including escaped ones.
    return obj


def portable(name: str) -> str:
    """Require an unambiguous POSIX-relative name, even on Windows."""
    if (type(name) is not str or not 0 < len(name) <= 1024
            or any(c in '\\:*?"<>|' or unicodedata.category(c) in
                   {"Cc", "Cf", "Cs", "Zp", "Zl"} for c in name)):
        raise ValueError("unsafe relative path")
    for part in name.split("/"):
        if (not part or part in (".", "..") or part.endswith((" ", "."))
                or part.casefold() == ".git" or len(part.encode()) > 255
                or re.fullmatch(r"con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9¹²³]",
                                part.split(".")[0].rstrip(), re.I)):
            raise ValueError("unsafe path component")
    return name


def check_tree(paths):
    keys = [unicodedata.normalize("NFC", portable(p)).casefold() for p in paths]
    seen = set(keys)
    if len(seen) != len(keys):
        raise ValueError("ambiguous file tree")
    for key in keys:
        for i, char in enumerate(key):
            if char == "/" and key[:i] in seen:
                raise ValueError("file shadows directory")


def regular_path(path: Path, *, directory=False, missing=False):
    """Reject symlinks and reparse points in every existing component."""
    if ".." in path.parts:
        raise ValueError("parent traversal")
    path = path.absolute()
    for item in (*reversed(path.parents), path):
        try:
            info = item.lstat()
        except FileNotFoundError:
            if missing:
                return
            raise
        is_dir = directory or item != path
        if (getattr(info, "st_file_attributes", 0) & 0x400 or
                not (stat.S_ISDIR if is_dir else stat.S_ISREG)(info.st_mode)):
            raise ValueError("unsafe filesystem entry")


def read_bytes(path: Path, limit=MAX_TOTAL) -> bytes:
    regular_path(path)
    with path.open("rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError("oversize file")
    return data


def tool_roots(values, selected, repo=None):
    roots = {}
    for item in values:
        key, _, raw = item.partition("=")
        root = Path(raw)
        if key not in selected or key in roots or not root.is_absolute():
            raise ValueError("invalid tool root")
        regular_path(root, directory=True)
        if repo and (root.is_relative_to(repo) or repo.is_relative_to(root)):
            raise ValueError("use a separate trusted tool directory")
        roots[key] = os.fspath(root)
    return roots


@dataclass(frozen=True, slots=True)
class Artifact:
    path: str
    body: str
    kind: str = "file"

    def __post_init__(self):
        portable(self.path)
        if (self.kind not in ("file", "symlink") or type(self.body) is not str
                or "\0" in self.body or len(self.body.encode()) > MAX_FILE):
            raise ValueError("invalid artifact")
        if self.kind == "symlink":
            portable(self.body)


@dataclass(frozen=True, slots=True)
class Case:
    id: str
    expected: bool
    artifacts: tuple[Artifact, ...]

    def __post_init__(self):
        if (type(self.id) is not str or not ID.fullmatch(self.id)
                or type(self.expected) is not bool or type(self.artifacts) is not tuple
                or not 1 <= len(self.artifacts) <= 64
                or not all(type(a) is Artifact for a in self.artifacts)):
            raise ValueError("invalid case")
        check_tree(a.path for a in self.artifacts)

    @property
    def sha256(self):
        return digest(canonical([asdict(a) for a in self.artifacts]))


def parse_cases(data: bytes) -> tuple[Case, ...]:
    import io
    if len(data) > MAX_TOTAL:
        raise ValueError("oversize corpus")
    cases = {}
    for line_no, line in enumerate(io.BytesIO(data), 1):
        if line_no > MAX_CASES * 4:
            raise ValueError("too many lines")
        if not line.strip():
            continue
        row = strict_json(line)
        if (not isinstance(row, dict) or row.get("schema", "raw-artifact/v1") != "raw-artifact/v1"
                or not {"id", "expected", "artifacts"} <= row.keys()
                or type(row["artifacts"]) is not list
                or not all(type(x) is dict and {"path", "body"} <= x.keys()
                           and x.keys() <= {"path", "body", "kind"} for x in row["artifacts"])):
            raise ValueError("invalid raw fixture")
        case = Case(row["id"], row["expected"], tuple(Artifact(**x) for x in row["artifacts"]))
        if case.id in cases or len(cases) >= MAX_CASES:
            raise ValueError("duplicate or excess cases")
        cases[case.id] = case
    if not cases:
        raise ValueError("empty corpus")
    return tuple(cases.values())


@dataclass(frozen=True, slots=True)
class Hit:
    rule: str
    severity: str
    line: int = 0

    def __post_init__(self):
        if (not isinstance(self.rule, str) or not ID.fullmatch(self.rule)
                or self.severity not in LEVELS or type(self.line) is not int
                or not 0 <= self.line <= 2**31 - 1):
            raise ValueError("invalid finding")


@dataclass(frozen=True, slots=True)
class Decision:
    status: str
    blocked: bool | None = None
    hits: tuple[Hit, ...] = ()

    def __post_init__(self):
        if (self.status not in STATES or type(self.hits) is not tuple
                or not all(type(x) is Hit for x in self.hits)):
            raise ValueError("invalid result")
        if self.status == "SCORED":
            if type(self.blocked) is not bool or (self.hits and not self.blocked):
                raise ValueError("ambiguous prediction")
        elif self.blocked is not None or self.hits:
            raise ValueError("unscored cases cannot carry predictions")
