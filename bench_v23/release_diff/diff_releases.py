"""Compare two complete versioned reports and write an immutable review directory."""
from __future__ import annotations

import html
from pathlib import Path
import shutil
import sys
import tempfile
import unicodedata

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from live_adapters.core import (MAX_CASES, Parser, SHA, canonical, digest, read_bytes,
                                regular_path, strict_json)

BUCKETS = ("newly_blocked", "newly_allowed", "unchanged_blocked", "unchanged_allowed")
LABELS = ("Newly blocked", "Newly allowed", "Still blocked", "Still allowed")
TABLE = {(False, True): BUCKETS[0], (True, False): BUCKETS[1],
         (True, True): BUCKETS[2], (False, False): BUCKETS[3]}


def _label(value):
    if (type(value) is not str or not value or value != value.strip() or len(value) > 256
            or any(unicodedata.category(c) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for c in value)
            or unicodedata.normalize("NFC", value) != value):
        raise ValueError("invalid identifier")
    return value


def _hash(value):
    if type(value) is not str or not SHA.fullmatch(value):
        raise ValueError("invalid SHA-256")
    return value


def _complete(obj):
    if (obj.get("status", "SCORED") not in ("COMPLETE", "SCORED", "OK")
            or obj.get("complete", True) is not True
            or any(obj.get(k) for k in ("error", "errors", "scan_errors", "skipped", "incomplete"))):
        raise ValueError("incomplete report")


def validate(report):
    if type(report) is not dict:
        raise ValueError("expected a report")
    _complete(report)
    _label(report.get("version"))
    _hash(report.get("corpus_sha256"))
    if "tool" in report:
        _label(report["tool"])
    rows = report.get("units")
    if type(rows) is not list or not 1 <= len(rows) <= MAX_CASES:
        raise ValueError("invalid units")
    size = report.get("corpus_size", len(rows))
    if type(size) is not int or size < len(rows):
        raise ValueError("invalid corpus size")
    units = {}
    for row in rows:
        if type(row) is not dict:
            raise ValueError("invalid unit")
        _complete(row)
        key = _label(row.get("id"))
        if key in units or type(row.get("blocked")) is not bool:
            raise ValueError("duplicate unit or nonboolean decision")
        if "input_sha256" in row:
            _hash(row["input_sha256"])
        rules = row.get("rules")
        if type(rules) is not list or len(rules) > 4096:
            raise ValueError("missing or invalid rules")
        unique = {_label(r) for r in rules}
        if len(unique) != len(rules):
            raise ValueError("repeated rule")
        units[key] = (row["blocked"], unique, row.get("input_sha256"))
    if len({x[2] is None for x in units.values()}) != 1:
        raise ValueError("partial input hashes")
    return units


def compare(before, after):
    old, new = validate(before), validate(after)
    if (before["corpus_sha256"] != after["corpus_sha256"] or old.keys() != new.keys()
            or before.get("tool") != after.get("tool")
            or before.get("corpus_size", len(old)) != after.get("corpus_size", len(new))):
        raise ValueError("corpus, unit set or tool mismatch")
    result = {"schema": "release-diff/v1", "tool": before.get("tool"),
              "before": before["version"], "after": after["version"],
              "corpus_sha256": before["corpus_sha256"], "unit_count": len(old),
              "corpus_size": before.get("corpus_size", len(old)),
              "unit_hashes_checked": next(iter(old.values()))[2] is not None,
              "report_sha256": {"before": digest(canonical(before)),
                                "after": digest(canonical(after))},
              **{k: [] for k in BUCKETS}, "rule_changes": []}
    for key in sorted(old):
        left, a, h1 = old[key]
        right, b, h2 = new[key]
        if h1 != h2:
            raise ValueError("unit content mismatch")
        result[TABLE[left, right]].append(key)
        if a != b:
            result["rule_changes"].append({"id": key, "added": sorted(b-a), "removed": sorted(a-b)})
    result["counts"] = {k: len(result[k]) for k in (*BUCKETS, "rule_changes")}
    result["blocked_delta"] = len(result["newly_blocked"]) - len(result["newly_allowed"])
    return result


def _md(value):
    # Entity-encode Markdown punctuation, including pipes, backticks, hyphens, and periods.
    return "".join(c if c.isalnum() or c == " " else f"&#{ord(c)};" for c in value)


def _review(d):
    return (f"Matched {d['unit_count']} of {d['corpus_size']} corpus units. "
            f"Net change in blocked units {d['blocked_delta']:+d}. "
            f"Per-unit digests {'matched' if d['unit_hashes_checked'] else 'were not supplied'}.")


def markdown(d):
    lines = ["# Release decision review", "",
             f"**{_md(d['tool'] or 'Scan')}** · {_md(d['before'])} → {_md(d['after'])}", "",
             _review(d), "", "| Decision | Units |", "|---|---:|"]
    lines += [f"| {title} | {d['counts'][k]} |" for k, title in zip(BUCKETS, LABELS)]
    lines += ["", "Review newly allowed units for lost coverage and newly blocked units for "
              "false positives. Confirm intent with the unit owner before approval.", ""]
    for k, title in zip(BUCKETS, LABELS):
        lines += ["## " + title, ""]
        lines += (["- " + _md(x) for x in d[k]] or ["None"])
        lines += [""]
    lines += [f"## Rule changes ({len(d['rule_changes'])})", "",
              "These changes can overlap any decision group.", "",
              "| Unit | Added | Removed |", "|---|---|---|"]
    for row in d["rule_changes"]:
        cells = [_md(row["id"])] + [", ".join(map(_md, row[k])) or "—" for k in ("added", "removed")]
        lines.append("| " + " | ".join(cells) + " |")
    if not d["rule_changes"]:
        lines.append("| — | — | — |")
    lines += ["", "## Evidence", "", f"- Corpus SHA-256 \x60{d['corpus_sha256']}\x60",
              f"- Before, canonical SHA-256 \x60{d['report_sha256']['before']}\x60",
              f"- After, canonical SHA-256 \x60{d['report_sha256']['after']}\x60", "",
              "## Decision record", "", "Reviewer __________   Date __________",
              "", "Approve / hold __________   Rationale and follow-up __________", ""]
    return "\n".join(lines)


CSS = """
*{box-sizing:border-box}body{margin:0;background:#f1f4f6;color:#172c38;
font:16px/1.52 system-ui,sans-serif}main{background:white;max-width:990px;margin:3rem auto;
padding:5%;border-top:7px solid #11695f}header small{font-weight:bold;color:#11695f;
letter-spacing:.13em}h1{font-size:2rem;line-height:1.16;margin:.5rem 0}h2{font-size:1.14rem;
margin:2rem 0 .55rem;break-after:avoid}p{margin:.55rem 0}section{display:grid;
grid-template-columns:repeat(4,1fr);gap:.6rem;margin:1.65rem 0}article{padding:1rem;
background:#f1f5f7;border-top:3px solid #527084;break-inside:avoid}article:nth-child(1){border-color:#14695d}
article:nth-child(2){border-color:#a14517}b{display:block;font-size:2rem;font-variant-numeric:tabular-nums}
aside{border-left:3px solid #ad6a2b;padding:.5rem 1rem;background:#fff8ee}
table{width:100%;border-collapse:collapse;text-align:left;table-layout:fixed}
th,td{padding:.52rem;border-bottom:1px solid #c8d4dc;vertical-align:top}th{background:#eaf0f2}
tr,li,footer{break-inside:avoid}ul{padding-left:1.4rem;margin-top:.3rem}code{font-size:.87em}
main,td,code{overflow-wrap:anywhere}footer{margin-top:2rem;border-top:1px solid #aab9bf}
@media(max-width:640px){main{margin:0}section{grid-template-columns:1fr 1fr}}
@page{margin:16mm}@media print{body{font-size:10pt;background:white;color:black}
main{margin:0;max-width:none;padding:0}article{border:1px solid #555}thead{display:table-header-group}
h1{font-size:19pt}h2{font-size:12pt}section{gap:4pt}b{font-size:16pt}}
"""


def html_report(d):
    e = html.escape
    lines = ['<!doctype html><html lang="en"><head><meta charset="utf-8">',
             """<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">""",
             '<meta name="viewport" content="width=device-width,initial-scale=1">',
             '<title>Release decision review</title><style>', CSS, '</style></head><body><main>',
             '<header><small>RELEASE DECISION REVIEW</small>',
             f"<h1>{e(d['before'])} → {e(d['after'])}</h1>",
             f"<p>{e(d['tool'] or 'Scan')} · {_review(d)}</p></header><section>"]
    for k, title in zip(BUCKETS, LABELS):
        lines.append(f"<article>{title}<b>{d['counts'][k]}</b></article>")
    lines += ["</section><aside>Check newly allowed units for lost coverage and newly blocked "
              "units for false positives. Confirm intent with the unit owner.</aside>"]
    for k, title in zip(BUCKETS, LABELS):
        lines.append(f"<h2>{title}</h2>")
        lines.append("<ul>" + "".join(f"<li><code>{e(x)}</code></li>" for x in d[k]) +
                     "</ul>" if d[k] else "<p>None</p>")
    lines += [f"<h2>Rule changes ({len(d['rule_changes'])})</h2>",
              "<p>These changes can overlap any decision group.</p>",
              "<table><thead><tr><th>Unit</th><th>Added</th><th>Removed</th></tr></thead><tbody>"]
    for row in d["rule_changes"]:
        cells = [e(row["id"])] + ["<br>".join(map(e, row[k])) or "—" for k in ("added", "removed")]
        lines.append("<tr>" + "".join("<td>" + x + "</td>" for x in cells) + "</tr>")
    if not d["rule_changes"]:
        lines.append('<tr><td colspan="3">None</td></tr>')
    lines += ["</tbody></table><h2>Evidence · SHA-256</h2>"]
    for label, sha in (("Corpus", d["corpus_sha256"]), ("Before, canonical", d["report_sha256"]["before"]),
                       ("After, canonical", d["report_sha256"]["after"])):
        lines.append(f"<p>{label}<br><code>{e(sha)}</code></p>")
    lines += ["<footer><h2>Decision record</h2><p>Reviewer __________ &nbsp; Date __________</p>",
              "<p>Approve / hold __________ &nbsp; Rationale and follow-up __________</p></footer>",
              "</main></body></html>\n"]
    return "\n".join(lines)


def render(d):
    docs = {"diff.json": canonical(d) + b"\n", "diff.md": markdown(d).encode(),
            "diff.html": html_report(d).encode()}
    docs["SHA256SUMS"] = "".join(f"{digest(docs[k])}  {k}\n" for k in sorted(docs)).encode()
    return docs


def write_reports(target: Path, result):
    regular_path(target.parent, directory=True)
    if target.exists() or target.is_symlink() or target.name in ("", ".", ".."):
        raise ValueError("new output directory required")
    tmp = Path(tempfile.mkdtemp(dir=target.parent))
    try:
        for name, data in render(result).items():
            (tmp / name).write_bytes(data)
        tmp.rename(target)
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)


def main(argv=None):
    p = Parser(description=__doc__, allow_abbrev=False)
    p.add_argument("before", type=Path)
    p.add_argument("after", type=Path)
    p.add_argument("--out", type=Path, required=True, help="new directory under an existing parent")
    args = p.parse_args(argv)
    try:
        result = compare(strict_json(read_bytes(args.before)), strict_json(read_bytes(args.after)))
        write_reports(args.out, result)
        print(canonical(result["counts"]).decode())
    except (ValueError, TypeError, OSError, RecursionError):
        print("Comparison rejected. Check completeness, identities, input files and output path.",
              file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
