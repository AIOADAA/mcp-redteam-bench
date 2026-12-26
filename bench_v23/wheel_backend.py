"""Small offline PEP 517 wheel builder for this pure-Python distribution."""
from base64 import urlsafe_b64encode
import csv
import hashlib
import io
from pathlib import Path
import tomllib
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parent


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    project = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]
    name, version = project["name"], project["version"]
    stem = name.replace("-", "_") + "-" + version
    wheel = stem + "-py3-none-any.whl"
    info = stem + ".dist-info/"
    contents = {}
    for folder in ("live_adapters", "precommit_kit", "release_diff"):
        for path in (ROOT / folder).glob("*.py"):
            contents[path.relative_to(ROOT).as_posix()] = path.read_bytes()
    for filename in ("live_adapters/data/fixtures_e2e_60.jsonl", "precommit_kit/.pre-commit-hooks.yaml"):
        contents[filename] = (ROOT / filename).read_bytes()
    contents[info + "licenses/LICENSE"] = (ROOT / "LICENSE").read_bytes()
    contents[info + "WHEEL"] = (b"Wheel-Version: 1.0\nGenerator: agent-sec-bench\n"
                                b"Root-Is-Purelib: true\nTag: py3-none-any\n")
    contents[info + "METADATA"] = (
        f"Metadata-Version: 2.4\nName: {name}\nVersion: {version}\n"
        f"Summary: {project['description']}\nRequires-Python: {project['requires-python']}\n"
        "License-Expression: MIT\nLicense-File: licenses/LICENSE\n"
        "Description-Content-Type: text/markdown\n\n").encode() + (ROOT / "README.md").read_bytes()
    contents[info + "entry_points.txt"] = ("[console_scripts]\n" + "".join(
        f"{key} = {val}\n" for key, val in project["scripts"].items())).encode()
    record = io.StringIO(newline="")
    rows = csv.writer(record)
    for filename, data in sorted(contents.items()):
        sha = urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        rows.writerow([filename, "sha256=" + sha, len(data)])
    rows.writerow([info + "RECORD", "", ""])
    contents[info + "RECORD"] = record.getvalue().encode()
    with ZipFile(Path(wheel_directory) / wheel, "w") as z:
        for filename, data in sorted(contents.items()):
            z.writestr(ZipInfo(filename), data, compress_type=ZIP_DEFLATED)
    return wheel
