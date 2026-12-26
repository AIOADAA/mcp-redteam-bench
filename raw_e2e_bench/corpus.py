"""Strict read-only transport. Virtual paths are never passed to the OS."""
from __future__ import annotations

import ast
import hashlib
import json
import re
import stat
from dataclasses import asdict, dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
NAME = "fixtures_e2e_60.jsonl"
INDEX = "fixtures_sha256.json"
SCHEMA = "raw-artifact/v1"
FAMILIES = ("python", "shell-yaml", "discovery", "mcp", "config")
SLUG = re.compile(r"[a-z][a-z0-9-]{1,47}")
PATH = re.compile(r"[A-Za-z0-9._/-]{1,120}")


def strict_json(text: str | bytes):
    def mapping(items):
        obj = {}
        for key, value in items:
            if key in obj:
                raise ValueError("duplicate JSON key")
            obj[key] = value
        return obj

    def invalid(_):
        raise ValueError("floating-point JSON values are not allowed")

    if isinstance(text, bytes):
        text = text.decode("utf-8")
    try:
        return json.loads(text, object_pairs_hook=mapping, parse_constant=invalid,
                          parse_float=invalid)
    except RecursionError as exc:
        raise ValueError("JSON nesting too deep") from exc


def dump(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_regular(path: Path, limit: int = 1_048_576) -> bytes:
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
        raise ValueError("expected a small regular file")
    with path.open("rb") as src:
        data = src.read(limit + 1)
    if len(data) != st.st_size:
        raise ValueError("file changed during read")
    return data


@dataclass(frozen=True, slots=True)
class Artifact:
    path: str
    body: str
    kind: str = "file"


@dataclass(frozen=True, slots=True)
class Case:
    id: str
    pair: str
    family: str
    topic: str
    role: str
    expected: bool
    artifacts: tuple[Artifact, ...]

    def line(self) -> str:
        return dump({"schema": SCHEMA, **asdict(self)})

    @property
    def input_sha256(self) -> str:
        return sha(dump([asdict(f) for f in self.artifacts]).encode())


def safe_virtual(path: str) -> bool:
    return bool(PATH.fullmatch(path)) and not any(
        part in ("", ".", "..") for part in path.split("/")
    )


def parse_case(obj: dict) -> Case:
    fields = {"id", "pair", "family", "topic", "role", "expected", "artifacts", "schema"}
    if type(obj) is not dict or set(obj) != fields or obj["schema"] != SCHEMA:
        raise ValueError("unexpected raw schema or fields")
    if any(type(obj[k]) is not str for k in fields - {"artifacts", "expected"}):
        raise ValueError("invalid case metadata")
    pair, role = obj["pair"], obj["role"]
    if (not re.fullmatch(r"R[0-9]{3}", pair) or role not in ("poc", "control")
            or obj["id"] != pair + "-" + role or obj["expected"] is not (role == "poc")
            or obj["family"] not in FAMILIES or not SLUG.fullmatch(obj["topic"])):
        raise ValueError("invalid label or identity")
    raw = obj["artifacts"]
    if type(raw) is not list or not 1 <= len(raw) <= 12:
        raise ValueError("invalid artifact count")
    files = []
    seen = set()
    for item in raw:
        if (type(item) is not dict or set(item) != {"path", "body", "kind"}
                or any(type(v) is not str for v in item.values())):
            raise ValueError("invalid artifact")
        f = Artifact(**item)
        if (not safe_virtual(f.path) or f.path.casefold() in seen
                or f.kind not in ("file", "symlink")
                or (f.kind == "symlink" and not safe_virtual(f.body))
                or not 0 < len(f.body.encode()) <= 16384 or "\0" in f.body):
            raise ValueError("invalid virtual file")
        if f.path.endswith(".py"):
            tree = ast.parse(f.body)
            if (len(tree.body) != 1 or not isinstance(tree.body[0], ast.FunctionDef)
                    or tree.body[0].name != "specimen" or tree.body[0].decorator_list
                    or ast.dump(tree.body[0].args) != ast.dump(ast.parse(
                        "def specimen(): pass").body[0].args)
                    or tree.body[0].returns is not None
                    or any(isinstance(n, (ast.Import, ast.ImportFrom)) for n in ast.walk(tree))):
                raise ValueError("expected a dormant Python specimen")
        seen.add(f.path.casefold())
        files.append(f)
    return Case(obj["id"], pair, obj["family"], obj["topic"], role, obj["expected"], tuple(files))


def edit(a: Case, b: Case) -> tuple[int, str, int, str, str]:
    """Return the single changed field and its shortest contiguous replacement."""
    changes = [(i, name, getattr(f, name), getattr(g, name))
               for i, (f, g) in enumerate(zip(a.artifacts, b.artifacts, strict=True))
               for name in ("path", "kind", "body") if getattr(f, name) != getattr(g, name)]
    if len(changes) != 1:
        raise ValueError("need one changed field per pair")
    i, field, x, y = changes[0]
    head = 0
    while head < min(len(x), len(y)) and x[head] == y[head]:
        head += 1
    x, y = x[head:], y[head:]
    tail = 0
    while tail < min(len(x), len(y)) and x[-tail-1] == y[-tail-1]:
        tail += 1
    x, y = x[:len(x)-tail], y[:len(y)-tail]
    if max(len(x), len(y)) > 80 or "\n" in x + y or "\r" in x + y:
        raise ValueError("replacement exceeds a single local edit")
    return i, field, head, x, y


def validate(rows: tuple[Case, ...]) -> None:
    if len(rows) != 60 or len({r.input_sha256 for r in rows}) != len(rows):
        raise ValueError("incorrect size or repeated raw input")
    if any(parse_case(strict_json(r.line())) != r for r in rows):
        raise ValueError("invalid in-memory case")
    if {r.family for r in rows} != set(FAMILIES) or len({r.topic for r in rows}) != 30:
        raise ValueError("missing families or repeated topic")
    for n, (poc, control) in enumerate(zip(rows[::2], rows[1::2], strict=True), 1):
        if (poc.pair != f"R{n:03}" or poc.pair != control.pair
                or (poc.role, control.role) != ("poc", "control")
                or poc.topic != control.topic or poc.family != control.family):
            raise ValueError("mispaired cases")
        edit(poc, control)


def decode(data: bytes) -> tuple[Case, ...]:
    if not data.endswith(b"\n") or b"\r" in data or len(data) > 1_048_576:
        raise ValueError("invalid JSONL framing")
    rows = []
    for line in data[:-1].split(b"\n"):
        if not line or len(line) > 32768:
            raise ValueError("bad line length")
        case = parse_case(strict_json(line))
        if case.line().encode() != line:
            raise ValueError("noncanonical fixture")
        rows.append(case)
    result = tuple(rows)
    validate(result)
    return result


def _index(data: bytes, cases: tuple[Case, ...]) -> bytes:
    return (dump({"schema": "raw-index/v1", "file": NAME, "sha256": sha(data),
                  "rows": {r.id: sha(r.line().encode()) for r in cases}}) + "\n").encode()


def index_bytes(data: bytes) -> bytes:
    return _index(data, decode(data))


def load_verified(directory: Path = HERE) -> tuple[Case, ...]:
    if directory.is_symlink():
        raise ValueError("linked corpus directory")
    data = read_regular(directory / NAME)
    index = read_regular(directory / INDEX, 16384)
    meta = strict_json(index)
    if type(meta) is not dict or meta.get("sha256") != sha(data):
        raise ValueError("fixture manifest mismatch")
    from .generate import generate
    if data != generate():
        raise ValueError("corpus differs from the release generator")
    cases = decode(data)
    if index != _index(data, cases):
        raise ValueError("fixture manifest mismatch")
    return cases
