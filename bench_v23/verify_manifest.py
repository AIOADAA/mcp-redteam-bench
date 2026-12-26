"""Check the exact regular-file inventory of a clean source extraction."""
import hashlib
import json
from pathlib import Path
import stat
import sys

NAME = "MANIFEST_SHA256.json"


def inventory(root):
    files = {}
    pending = [root]
    while pending:
        item = pending.pop()
        info = item.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("unsafe tree")
        if stat.S_ISDIR(info.st_mode):
            pending.extend(item.iterdir())
            continue
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("unexpected entry")
        name = item.relative_to(root).as_posix()
        if name == NAME:
            continue
        with item.open("rb") as f:
            files[name] = hashlib.file_digest(f, "sha256").hexdigest()
    return files


def manifest_bytes(files):
    return (json.dumps({"algorithm": "sha256", "files": files},
                       sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()


def verify(root):
    files = inventory(root)
    if not files or (root / NAME).read_bytes() != manifest_bytes(files):
        raise ValueError("manifest mismatch")
    return len(files)


if __name__ == "__main__":
    try:
        print(f"Verified {verify(Path(__file__).absolute().parent)} files (SHA-256).")
    except (OSError, ValueError):
        print("Verification failed. Use a clean extraction and python -B.", file=sys.stderr)
        raise SystemExit(1)
