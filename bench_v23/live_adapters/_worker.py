"""Isolated worker. Only its private protocol descriptor returns data."""
import os
from pathlib import Path
import sys


def _offline(event, args):
    if (event.startswith(("subprocess.", "socket.", "os.spawn", "os.exec", "os.posix_spawn"))
            or event in {"os.system", "os.startfile", "os.fork", "pty.spawn", "webbrowser.open"}):
        raise PermissionError("offline scanner only")


def main():
    out = os.fdopen(os.dup(1), "wb")
    with open(os.devnull, "wb") as sink:
        for fd in (1, 2):
            os.dup2(sink.fileno(), fd)
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from dataclasses import asdict
    import re
    from live_adapters import bridges
    from live_adapters.core import Artifact, Decision, TOOLS, canonical, check_tree, strict_json

    sys.addaudithook(_offline)
    max_req = 64 * 1024 * 1024
    raw_req = sys.stdin.buffer.read(max_req + 1)
    if len(raw_req) > max_req:
        raise ValueError("worker request exceeds size limit")
    request = strict_json(raw_req)
    tool = request["tool"]
    if tool not in TOOLS:
        raise ValueError("unknown binding")
    version = None
    try:
        engine, version = bridges.resolve(tool, request["root"])
        if not isinstance(version, str) or not re.fullmatch(r"v?\d+(?:\.\d+){1,3}(?:(?:a|b|rc)\d+)?", version):
            version = None
        default = None
    except bridges.Absent:
        default = Decision("SKIPPED_UNINSTALLED")
    except (Exception, SystemExit):
        default = Decision("ERROR")

    def files(raw):
        items = tuple(Artifact(**x) for x in raw)
        check_tree(a.path for a in items)
        return items

    rows = []
    for job in request["jobs"]:
        if default is not None:
            decision = default
        else:
            try:
                items = files(job["files"])
                before = files(job["before"]) if job["before"] is not None else None
                if not items and not before:
                    raise ValueError("empty job")
                if request["fixture_mode"] and tool == "sag" and not bridges.sag_fixture(items):
                    raise bridges.Unsupported
                decision = bridges.inspect(tool, engine, items, before)
            except bridges.Unsupported:
                decision = Decision("SKIPPED_UNSUPPORTED")
            except (Exception, SystemExit):
                decision = Decision("ERROR")
        rows.append(asdict(decision))
    with out:
        out.write(canonical({"version": version, "rows": rows}))


if __name__ == "__main__":
    main()
