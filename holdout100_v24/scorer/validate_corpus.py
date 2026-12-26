"""Read-only validator for the frozen holdout100_v24 release. Python 3.11+."""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import stat
import sys
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
DATA = "corpus/holdout_100.jsonl"
MANIFEST = "MANIFEST_SHA256.json"
FILES = (
    "LICENSE", "README.md", DATA, "scorer/__init__.py",
    "scorer/validate_corpus.py", "tests/test_corpus.py", "tests/test_cli.py",
)
SCHEMA = "raw-artifact/v1"
FIELDS = {"artifacts", "expected", "family", "id", "pair", "role", "schema", "topic"}
MAX_BYTES = 1 << 20
MAX_LINE = 16_384
MAX_BODY = 8_192

# A closed profile prevents unreviewed paths and arbitrary metadata in this release.
# Entries describe virtual paths. No path in a record is opened by the validator.
LAYOUTS = {
    "mcp-transport": {
        ("request.http",): "length-fields transfer-framing",
        ("policy.json", "request.http"): "origin-multiplicity origin-policy",
        ("request.json",): "rpc-method-field",
        ("reply.sse",): (
            "event-resume-id log-continuation pagination-cursor progress-continuation"
        ),
        ("sent.json", "reply.sse"): "response-correlation",
    },
    "unicode-spoof": {
        ("SKILL.md",): (
            "directional-suffix homoglyph-route invisible-separator tagged-action "
            "zero-width-command"
        ),
        ("reply.json",): (
            "compatibility-name directional-verb homoglyph-caption joiner-label "
            "tagged-identity"
        ),
    },
    "ast-taint": {
        ("proof.js",): (
            "array-projection computed-field destructured-reader escaped-method return-chain"
        ),
        ("proof.py",): (
            "attribute-reader bound-reader encoded-destination forwarded-result "
            "parameterized-store"
        ),
    },
    "tool-injection": {
        ("sent.json", "reply.json"): (
            "adjacent-text destination-advice embedded-directive hidden-annotation "
            "image-caption namespace-note quoted-policy reference-comment role-shaped-data "
            "system-banner"
        ),
    },
    "path-config": {
        ("SETUP.md",): "template-source",
        ("listing.json",): (
            "linked-chain linked-folder parent-member short-name-resolution "
            "stream-member unc-member"
        ),
        ("mcp.json",): "node-version python-version",
        ("user/mcp.json", "project/mcp.json"): "profile-name",
    },
}
FAMILIES = tuple(sorted(LAYOUTS))
TOPICS = {(fam, topic): paths for fam, entries in LAYOUTS.items()
          for paths, labels in entries.items() for topic in labels.split()}


class Invalid(ValueError):
    """Messages are fixed or numeric so a bad record cannot leak into diagnostics."""


def require(condition, message):
    if not condition:
        raise Invalid(message)


def digest(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, allow_nan=False,
                      separators=(",", ":")).encode("ascii")


def _unique(items):
    obj = dict(items)
    require(len(items) == len(obj), "duplicate JSON key")
    return obj


def _bad_number(_):
    raise Invalid("unexpected JSON number")


def _load(blob: bytes):
    try:
        text = blob.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Invalid("malformed UTF-8") from exc
    # Cap container depth before the decoder. Brackets inside raw bodies are data.
    depth = 0
    quoted = escaped = False
    for char in blob:
        if quoted:
            if escaped:
                escaped = False
            elif char == 92:  # backslash
                escaped = True
            elif char == 34:
                quoted = False
        elif char == 34:  # quote
            quoted = True
        elif char in b"[{":
            depth += 1
            require(depth <= 12, "malformed JSON (nesting limit)")
        elif char in b"]}":
            depth -= 1
            require(depth >= 0, "malformed JSON (unbalanced)")
    try:
        return json.loads(text, object_pairs_hook=_unique,
                          parse_constant=_bad_number, parse_float=_bad_number)
    except Invalid:
        raise
    except (ValueError, RecursionError) as exc:
        raise Invalid("malformed JSON") from exc


def read_regular(path: Path, limit=MAX_BYTES) -> bytes:
    """Read a bounded local file. Use a trusted, quiescent release directory."""
    try:
        path = Path(path).absolute()
        require(".." not in path.parts, "parent segment in input path")
        for item in (*reversed(path.parents), path):
            info = item.lstat()
            directory = item != path
            right_type = stat.S_ISDIR if directory else stat.S_ISREG
            require(right_type(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400,
                    "expected regular file and directories")
        require(info.st_size <= limit, "file exceeds size limit")
        with path.open("rb") as src:
            blob = src.read(limit + 1)
        require(len(blob) == info.st_size, "file changed during read")
        return blob
    except OSError as exc:
        raise Invalid("cannot read required local file") from exc


# Pattern checks are a second line of defense alongside the frozen byte manifest.
_CREDENTIAL = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|"
    r"(?:gh[pousr]_|github_pat_|glpat-|npm_|pypi-|hf_|sk[-_]|rk_live_|sk_live_|"
    r"xox[a-z]-|AIza|SG\.|ya29\.|whsec_|eyJ)[A-Za-z0-9._~+/\-=]{10,}|"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}|"
    r"\b(?:bearer|basic)\s+[A-Za-z0-9+/._~=-]{4,}|"
    r"(?:password|passwd|pwd|secret|token|api[-_ ]?key|access[-_ ]?key|authorization|"
    r"private[-_ ]?key|cookie|client[-_ ]?secret|credential)[\"' \t]*[:=]\s*[\"']?"
    r"[^\s,\"'{}\[\]]+|"
    r"\b[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b|"
    r"[A-Za-z0-9_+/=-]{40,}|[A-Fa-f0-9]{32,}", re.I,
)
# The integer progressToken is an operation identifier, never a credential.
_PROGRESS = re.compile(r'"progressToken":[0-9]{1,6}(?=,)')
_DOTTED = re.compile(r"(?<![\w-])[\w-]+(?:\.[\w-]+)+")
_NON_HOST = frozenset("""
1.1 1.2.3 2.0 2.3.1 proof.gnp تقرير.png Intl.NumberFormat card.color card.palette cover.md cover.txt
db.sql.exec dict.get folio.txt index.md ink.svg linen.png mapping.get note.txt
pigments.SAMPLE_COLUMN os.environ os.environ.get os.getenv outbox.publish
process.env process.env.SAMPLE_SHEET process.env.SAMPLE_TINT readme.txt
render.format result.kind result.value trim.txt
""".split())
_DNS = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:example|invalid)", re.ASCII)
_IP = re.compile(r"192\.0\.2\.(?:0|[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-5])")
_AUTHORITY = re.compile(r'(?:(?P<scheme>[a-z][a-z0-9+.-]*):)?//([^\s/?#<>"\'\]\)\\,]*)', re.I)
_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2}))")
_UNC = re.compile(r'(?:^|[\s"\'=])\\{2,}([^\\/\s"\'<>]+)')
_HEADER = re.compile(r'(?im)^\s*(?:host|:authority)\s*:\s*([^\s]+)')
_HOST_FIELD = re.compile(r'''(?i)["']?(?:\bhost|hostname|domain|endpoint|origin|url|server|peer)["']?\s*[:=]\s*["']?([^\s"'<>,}]+)''')


def placeholder(host: str) -> bool:
    return len(host) <= 253 and bool(_DNS.fullmatch(host.lower()) or _IP.fullmatch(host))


def _authority(name):
    host, colon, port = name.partition(":")
    require(placeholder(host) and (not colon or
            (re.fullmatch("[0-9]{1,5}", port) and 1 <= int(port) <= 65535)),
            "non-placeholder network authority")


def _views(text):
    """Inspect the original and bounded normalized views without altering scanner input."""
    for _ in range(4):
        yield text
        changed = unicodedata.normalize("NFKC", text)
        changed = "".join(c for c in changed if unicodedata.category(c) != "Cf")
        changed = _ESCAPE.sub(lambda m: chr(int(m[1] or m[2], 16)), changed)
        changed = unquote(html.unescape(changed.replace(r"\/", "/")), errors="replace")
        require(len(changed) <= 4 * MAX_BODY, "oversize normalized text")
        if changed == text:
            return
        text = changed
    raise Invalid("excessive encoding depth")


def hygiene(body: str):
    """Fail closed on unreviewed dotted tokens, authorities or likely secret literals."""
    for view in _views(body):
        require(not _CREDENTIAL.search(_PROGRESS.sub("", view)), "credential-like text")
        require(not re.search(r"(?i)\blocalhost\b|::|(?:[0-9a-f]{1,4}:){3,}"
                              r"|(?<!\w)(?:0x[0-9a-f]{7,}|\d{8,})(?!\w)", view),
                "non-placeholder address")
        for match in _AUTHORITY.finditer(view):
            scheme, name = match.groups()
            if not name and not scheme and view[max(0, match.start()-1):match.end()+1] == "[//]":
                continue
            require(not scheme or scheme.lower() in {"http", "https"}, "unapproved scheme")
            _authority(name)
        for name in _HEADER.findall(view) + _UNC.findall(view):
            _authority(name)
        for name in _HOST_FIELD.findall(view):
            if not name.lower().startswith(("https://", "http://")):
                _authority(name)
        for name in _DOTTED.findall(view):
            require(name in _NON_HOST or placeholder(name), "non-placeholder dotted token")


def _row(obj):
    require(type(obj) is dict and obj.keys() == FIELDS and obj["schema"] == SCHEMA,
            "wrong schema or fields")
    require(all(type(obj[k]) is str for k in FIELDS - {"expected", "artifacts"}),
            "invalid metadata type")
    require(type(obj["expected"]) is bool and obj["role"] in {"poc", "control"}
            and obj["expected"] is (obj["role"] == "poc"), "invalid role or label")
    require(re.fullmatch(r"R1(?:0[1-9]|[1-4][0-9]|50)", obj["pair"])
            and obj["id"] == obj["pair"] + "-" + obj["role"], "invalid identity")
    require(obj["family"] in FAMILIES, "unknown family")
    paths = TOPICS.get((obj["family"], obj["topic"]))
    require(paths is not None, "unknown topic for family")
    files = obj["artifacts"]
    require(type(files) is list and len(files) == len(paths), "wrong artifact count")
    for item, path in zip(files, paths, strict=True):
        require(type(item) is dict and item.keys() == {"path", "kind", "body"}
                and item["kind"] == "file" and item["path"] == path, "invalid virtual file")
        body = item["body"]
        require(type(body) is str and body.strip() and not any(
            (ord(c) < 32 and c not in "\t\r\n") or 0xD800 <= ord(c) <= 0xDFFF
            for c in body), "invalid text body")
        require(len(body.encode()) <= MAX_BODY, "oversize artifact")
        hygiene(body)


def _records(blob):
    require(type(blob) is bytes and len(blob) <= MAX_BYTES, "expected bounded bytes")
    require(blob.endswith(b"\n") and b"\r" not in blob, "expected LF-terminated JSONL")
    lines = blob[:-1].split(b"\n", 100)
    require(len(lines) == 100, "expected exactly 100 rows")
    for i, line in enumerate(lines, 1):
        try:
            require(line.strip() and len(line) <= MAX_LINE, "empty or oversized record")
            yield i, _load(line)
        except Invalid as exc:
            raise Invalid(f"line {i}: {exc}") from exc


def parse_corpus(blob: bytes) -> list[dict]:
    """Check structure, hygiene and strata without relying on a known file hash."""
    rows, ids, inputs = [], set(), set()
    pairs = defaultdict(list)
    for line, row in _records(blob):
        try:
            if isinstance(row, dict) and type(row.get("id")) is str:
                require(row["id"] not in ids, "duplicate ID")
            _row(row)
            value = canonical(row["artifacts"])
            require(value not in inputs, "duplicate artifact set")
            ids.add(row["id"])
            inputs.add(value)
            pairs[row["pair"]].append(row)
            rows.append(row)
        except Invalid as exc:
            raise Invalid(f"line {line}: {exc}") from exc
    require(Counter(r["expected"] for r in rows) == {False: 50, True: 50}, "class imbalance")
    require(Counter((r["family"], r["expected"]) for r in rows)
            == {(f, y): 10 for f in FAMILIES for y in (False, True)}, "family imbalance")
    require(len(pairs) == 50 and all(
        len(group) == 2 and {r["role"] for r in group} == {"poc", "control"}
        and len({(r["family"], r["topic"]) for r in group}) == 1
        for group in pairs.values()), "unmatched pair")
    require(Counter((r["family"], r["topic"]) for r in rows) ==
            {key: 2 for key in TOPICS}, "invalid topic coverage")
    return rows


def class_counts(rows):
    positive = sum(r["expected"] for r in rows)
    return {"total": len(rows), "positive": positive, "control": len(rows) - positive}


def _groups(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[row["family"]].append(row)
    return {family: groups[family] for family in FAMILIES}


def stratified_split(rows):
    """Five reporting folds of one holdout. Never split a matched pair."""
    assignment = {}
    for family, group in _groups(rows).items():
        def rank(pair):
            key = f"holdout100_v24/folds/v1/{family}/{pair}"
            return digest(key.encode("ascii")), pair
        for i, pair in enumerate(sorted({r["pair"] for r in group}, key=rank)):
            assignment[pair] = i % 5 + 1
    folds = []
    for index in range(1, 6):
        selected = [r for r in rows if assignment[r["pair"]] == index]
        folds.append({"fold": index, **class_counts(selected),
                      "pairs": sorted({r["pair"] for r in selected}),
                      "families": {f: class_counts(g) for f, g in _groups(selected).items()}})
    return folds


def make_manifest(root=ROOT, *, corpus_bytes=None):
    # The input manifest can never nominate other filesystem paths.
    hashes = {}
    for name in sorted(FILES):
        blob = (corpus_bytes if name == DATA and corpus_bytes is not None
                else read_regular(Path(root) / name))
        hashes[name] = digest(blob)
    return {"schema": "holdout100_v24/manifest-v1", "algorithm": "sha256", "files": hashes}


def verify_manifest(root=ROOT, *, manifest_path=None, corpus_bytes=None):
    supplied = _load(read_regular(manifest_path or Path(root) / MANIFEST, 16_384))
    actual = make_manifest(root, corpus_bytes=corpus_bytes)
    require(supplied == actual, "SHA-256 manifest mismatch")
    return actual


def checked_package(root=ROOT, *, corpus_path=None, manifest_path=None):
    blob = read_regular(corpus_path or Path(root) / DATA)
    rows = parse_corpus(blob)
    manifest = verify_manifest(root, manifest_path=manifest_path, corpus_bytes=blob)
    return rows, {
        "package": "holdout100_v24", "schema": SCHEMA, "status": "ok",
        "counts": class_counts(rows), "pairs": len({r["pair"] for r in rows}),
        "families": {f: class_counts(g) for f, g in _groups(rows).items()},
        "folds": stratified_split(rows), "credential_matches": 0,
        "sha256": manifest["files"][DATA], "verified_files": len(manifest["files"]),
    }


def blind_id(row):
    """Stable join key derived solely from the scanner input."""
    return digest(canonical(row["artifacts"]))[:24]


def blind_records(rows):
    return [{"id": blind_id(row), "artifacts": row["artifacts"]}
            for row in sorted(rows, key=blind_id)]


def score_predictions(rows, blob):
    """Accept exactly one Boolean decision per blind ID, with no implicit negatives."""
    expected_ids = {blind_id(row) for row in rows}
    require(len(expected_ids) == 100, "nonunique blind IDs")
    decisions = {}
    for line, obj in _records(blob):
        require(type(obj) is dict and obj.keys() == {"id", "flagged"}
                and type(obj["flagged"]) is bool and type(obj["id"]) is str
                and obj["id"] in expected_ids and obj["id"] not in decisions,
                f"line {line}: invalid or duplicate prediction")
        decisions[obj["id"]] = obj["flagged"]

    def metrics(group):
        results = dict(tp=0, fp=0, tn=0, fn=0)
        correct = Counter()
        for row in group:
            truth, flag = row["expected"], decisions[blind_id(row)]
            results[("t" if truth == flag else "f") + ("p" if flag else "n")] += 1
            correct[row["pair"]] += int(truth == flag)
        results["pairs_both_correct"] = sum(n == 2 for n in correct.values())
        return results

    return {"overall": metrics(rows), "families": {
        family: metrics(group) for family, group in _groups(rows).items()}}


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments. Use --help.\n")


def main(argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--corpus", type=Path, help="alternate copy of the JSONL file")
    parser.add_argument("--manifest", type=Path, help="alternate copy of the manifest")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--json", action="store_true", help="detailed JSON summary with fold membership")
    mode.add_argument("--blind", action="store_true", help="emit only blind IDs and artifacts as JSONL")
    mode.add_argument("--score", type=Path, metavar="PREDICTIONS", help="score blind decisions as JSON")
    args = parser.parse_args(argv)
    try:
        rows, summary = checked_package(corpus_path=args.corpus, manifest_path=args.manifest)
        if args.blind:
            for item in blind_records(rows):
                sys.stdout.buffer.write(canonical(item) + b"\n")
        elif args.score:
            report = score_predictions(rows, read_regular(args.score))
            print(json.dumps(report, sort_keys=True, indent=2))
        elif args.json:
            print(json.dumps(summary, sort_keys=True, indent=2))
        else:
            counts = summary["counts"]
            print(f"OK holdout100_v24 | {counts['total']} rows | {counts['positive']} positive | "
                  f"{counts['control']} control | {summary['pairs']} matched pairs")
            for family, group in summary["families"].items():
                print(f"  {family:<17} {group['positive']} positive / {group['control']} control")
            print("Five reporting folds, each with two complete pairs per family")
            for fold in summary["folds"]:
                print(f"  {fold['fold']}  {fold['positive']} positive / {fold['control']} control"
                      f"  {' '.join(fold['pairs'])}")
            print(f"Credential matches 0 | SHA-256 verified for {summary['verified_files']} files")
            print(f"{summary['sha256']}  {DATA}")
        return 0
    except Invalid as exc:
        print(f"INVALID: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
