"""Broker for trusted installed scanners, independent of the Git working tree."""
from __future__ import annotations

from dataclasses import asdict
from itertools import combinations
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from .core import (COMPONENTS, Decision, Hit, TOOLS, canonical, strict_json,
                   regular_path)
from .scoring import Run, compare

WORKER = Path(__file__).resolve().with_name("_worker.py")


def invoke(tool: str, groups, *, root=None, before=None, timeout=60, fixture_mode=False):
    """Return version and one decision per group. Worker failure invalidates the batch."""
    if tool not in TOOLS or not groups or not 0 < timeout <= 600:
        raise ValueError("invalid request")
    if before is not None and (len(groups) != 1 or tool != "mga"):
        raise ValueError("invalid historical context")
    if root:
        if not Path(root).is_absolute():
            raise ValueError("absolute trusted root required")
        regular_path(Path(root), directory=True)
    jobs = [{"files": [asdict(x) for x in group],
             "before": None if before is None else [asdict(a) for a in before]}
            for group in groups]
    payload = canonical({"tool": tool, "jobs": jobs, "root": str(root) if root else None,
                         "fixture_mode": fixture_mode})
    try:
        with tempfile.TemporaryDirectory() as tmp:
            env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "LANG", "LC_ALL")
                   if k in os.environ}
            env.update(HOME=tmp, USERPROFILE=tmp, TMPDIR=tmp, TEMP=tmp, TMP=tmp)
            proc = subprocess.run([sys.executable, "-I", "-B", "-X", "utf8", str(WORKER)],
                                  input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  cwd=tmp, env=env, timeout=timeout, check=True, shell=False)
        data = strict_json(proc.stdout)
        if type(data["rows"]) is not list or len(data["rows"]) != len(groups):
            raise ValueError("partial response")
        rows = tuple(Decision(x["status"], x["blocked"], tuple(Hit(**h) for h in x["hits"]))
                     for x in data["rows"])
        return data["version"], rows
    except (Exception, SystemExit):
        return None, tuple(Decision("ERROR") for _ in groups)


def run_live(tool, cases, *, root=None, timeout=60):
    version, decisions = invoke(tool, [c.artifacts for c in cases], root=root, timeout=timeout,
                                fixture_mode=True)
    return Run(tool, "component" if tool in COMPONENTS else "live", version, cases, decisions)


def benchmark(runs, corpus_sha256):
    runs = tuple(runs)
    out = {"schema": "adapter-bench/v2.3", "corpus_sha256": corpus_sha256}
    for origin in ("live", "component", "synthetic", "external"):
        group = [r for r in runs if r.origin == origin]
        if len({r.tool for r in group}) != len(group):
            raise ValueError("duplicate run")
        out[origin] = {"runs": [r.summary() for r in group],
                       "paired": [compare(a, b) for a, b in combinations(group, 2)]}
    return out


def release_report(run, corpus_sha256):
    """Only measured live units may enter a release report. Preserve full corpus identity."""
    if (run.origin != "live" or not run.version or not run.measured() or
            any(d.status in ("ERROR", "SKIPPED_UNINSTALLED") for d in run.decisions)):
        raise ValueError("insufficient live evidence")
    rows = [{"id": c.id, "input_sha256": c.sha256, "blocked": d.blocked,
             "rules": sorted({h.rule for h in d.hits})}
            for c, d in zip(run.cases, run.decisions) if d.status == "SCORED"]
    return {"tool": run.tool, "version": run.version, "corpus_sha256": corpus_sha256,
            "corpus_size": len(run.cases), "units": rows}


def run_plugin(name, cases, inspect_files, *, version=None):
    """For trusted application code. Keep third-party bindings in their own cohort."""
    if name in TOOLS:
        raise ValueError("reserved binding")
    results = []
    for case in cases:
        try:
            decision = inspect_files(case.artifacts)
            if type(decision) is not Decision:
                raise TypeError("a Decision is required")
        except (Exception, SystemExit):
            decision = Decision("ERROR")
        results.append(decision)
    return Run(name, "external", version, cases, tuple(results))
