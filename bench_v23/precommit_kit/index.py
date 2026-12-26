"""Read immutable Git objects selected by a single staged diff. No checkout."""
from __future__ import annotations

from dataclasses import dataclass
from io import BytesIO
import os
from pathlib import Path
import re
import shutil
import subprocess

from live_adapters.core import (Artifact, MAX_FILE, MAX_TOTAL, check_tree, digest, portable,
                                regular_path)

RAW = re.compile(rb":([0-7]{6}) ([0-7]{6}) ([0-9a-f]{40}|[0-9a-f]{64}) ([0-9a-f]{40}|[0-9a-f]{64}) ([AMDT])")
MAX_PATHS = 2000


@dataclass(frozen=True)
class Change:
    path: str
    old: str | None
    new: str | None


def git(*args, data=b""):
    exe = shutil.which("git")
    if not exe or not Path(exe).is_absolute():
        raise ValueError("trusted Git required")
    env = os.environ.copy()
    env.update(GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1", GIT_TERMINAL_PROMPT="0",
               GIT_OPTIONAL_LOCKS="0", GIT_ALLOW_PROTOCOL="")
    return subprocess.run([exe, "--no-pager", "-c", "core.fsmonitor=false", "-c",
                           "core.quotePath=false", *args], check=True, timeout=30,
                          input=data, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env=env, shell=False).stdout


def repo_root():
    root = Path.cwd()
    if not os.path.samefile(os.fsdecode(git("rev-parse", "--show-toplevel").removesuffix(b"\n")), root):
        raise ValueError("invoke at repository root")
    regular_path(root, directory=True)
    return root


def snapshot():
    return git("diff", "--cached", "--raw", "--no-renames", "--no-abbrev", "--no-ext-diff",
               "--no-textconv", "--ignore-submodules=none", "-z", "--")


def _oid(mode, value):
    if mode == b"000000" and not value.strip(b"0"):
        return None
    if mode not in (b"100644", b"100755") or not value.strip(b"0"):
        raise ValueError("unsupported Git mode or unresolved object")
    return value.decode("ascii")


def staged(root, raw, paths=()):
    requested = set()
    for path in paths:
        if os.name == "nt":
            path = path.replace("\\", "/")
        requested.add(portable(path))
        regular_path(root / path, missing=True)
    chunks = raw.split(b"\0")
    if chunks.pop() or len(chunks) % 2 or len(chunks) > MAX_PATHS * 2:
        raise ValueError("invalid or oversized diff")
    changes = []
    for i in range(0, len(chunks), 2):
        match = RAW.fullmatch(chunks[i])
        if not match:
            raise ValueError("unresolved Git index")
        path = portable(chunks[i+1].decode("utf-8"))
        if requested and path not in requested:
            continue
        old_mode, new_mode, old, new, _ = match.groups()
        regular_path(root / path, missing=True)
        changes.append(Change(path, _oid(old_mode, old), _oid(new_mode, new)))
    check_tree(c.path for c in changes)
    return changes


def load(changes, history):
    """History is needed only for names participating in the drift comparison."""
    current, prior = {}, {}
    todo = []
    for c in changes:
        if c.new:
            todo.append((current, c.path, c.new))
        if c.old and c.path in history:
            todo.append((prior, c.path, c.old))
    if not todo:
        return current, prior

    # Batch by object ID. No path or revision syntax reaches cat-file.
    oids = list(dict.fromkeys(oid for _, _, oid in todo))
    if any(not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", oid) for oid in oids):
        raise ValueError("invalid object ID")
    request = "".join(oid+"\n" for oid in oids).encode()
    headers = git("cat-file", "--batch-check", data=request).splitlines()
    sizes = {}
    for oid, header in zip(oids, headers, strict=True):
        name, kind, size = header.split()
        if name != oid.encode() or kind != b"blob" or not size.isdigit() or int(size) > MAX_FILE:
            raise ValueError("invalid or oversized object")
        sizes[oid] = int(size)
    if sum(sizes[oid] for _, _, oid in todo) > MAX_TOTAL:
        raise ValueError("oversize staged content")

    stream = BytesIO(git("cat-file", "--batch", data=request))
    bodies = {}
    for oid, header in zip(oids, headers, strict=True):
        if stream.readline() != header + b"\n":
            raise ValueError("object mismatch")
        blob = stream.read(sizes[oid])
        if len(blob) != sizes[oid] or stream.read(1) != b"\n":
            raise ValueError("truncated object")
        bodies[oid] = blob.decode("utf-8")
    if stream.read(1):
        raise ValueError("unexpected extra objects")
    for group, path, oid in todo:
        group[path] = Artifact(path, bodies[oid])
    return current, prior


def reference(name):
    return "file-" + digest(name.encode())[:16]
