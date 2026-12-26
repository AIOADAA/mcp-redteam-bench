"""Conditional accuracy estimates. An absent measurement has no prediction."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from fractions import Fraction
from math import sqrt
from typing import Callable

from .core import Artifact, Case, Decision, MAX_CASES, STATES, TOOLS, ID, TOOL_NAMES, COMPONENTS


def _counts(a, b):
    if any(type(i) is not int or i < 0 for i in (a, b)):
        raise ValueError("expected non-negative counts")


def wilson95(k: int, n: int):
    _counts(k, n)
    if k > n:
        raise ValueError("successes exceed trials")
    if not n:
        return None
    z = 1.959963984540054
    center = k + z*z/2
    radius = z * sqrt(k * (1-k/n) + z*z/4)
    return (0.0 if k == 0 else (center-radius)/(n+z*z),
            1.0 if k == n else (center+radius)/(n+z*z))


def mcnemar_exact(b: int, c: int) -> Fraction:
    """Twice the smaller binomial tail, clipped at one. No float summation."""
    _counts(b, c)
    n = b+c
    if n > MAX_CASES:
        raise ValueError("comparison exceeds corpus limit")
    term = total = 1
    for i in range(1, min(b, c)+1):
        term = term * (n-i+1) // i
        total += term
    return min(Fraction(1), Fraction(2*total, 1 << n))


def _rate(k, n):
    return {"k": k, "n": n, "estimate": k/n if n else None, "wilson95": wilson95(k, n)}


@dataclass(frozen=True)
class Run:
    tool: str
    origin: str
    version: str | None
    cases: tuple[Case, ...]
    decisions: tuple[Decision, ...]

    def __post_init__(self):
        if (self.origin not in ("live", "component", "synthetic", "external")
                or not ID.fullmatch(self.tool)
                or (self.origin == "live" and self.tool not in TOOL_NAMES)
                or (self.origin == "component" and self.tool not in COMPONENTS)
                or (self.origin in {"synthetic", "external"} and self.tool in TOOLS)
                or type(self.cases) is not tuple or type(self.decisions) is not tuple
                or not 1 <= len(self.cases) == len(self.decisions) <= MAX_CASES
                or not all(type(c) is Case for c in self.cases)
                or len({c.id for c in self.cases}) != len(self.cases)
                or not all(type(d) is Decision for d in self.decisions)):
            raise ValueError("invalid run")

    def measured(self):
        return {c.id: (c.expected, d.blocked) for c, d in zip(self.cases, self.decisions)
                if d.status == "SCORED"}

    def summary(self):
        counts = Counter(d.status for d in self.decisions)
        grid = Counter(self.measured().values())
        tp, fp = grid[True, True], grid[False, True]
        tn, fn = grid[False, False], grid[True, False]
        n = tp + fp + tn + fn
        return {"tool": self.tool, "origin": self.origin, "version": self.version,
                "total": len(self.cases), "scored": n,
                "statuses": {x: counts[x] for x in STATES},
                "confusion": {"TP": tp, "FP": fp, "TN": tn, "FN": fn} if n else None,
                "metrics": {"accuracy": _rate(tp+tn, n), "recall": _rate(tp, tp+fn),
                            "precision": _rate(tp, tp+fp), "specificity": _rate(tn, tn+fp),
                            "false_positive_rate": _rate(fp, fp+tn)} if n else None,
                "rows": [{"id": c.id, "status": d.status, "blocked": d.blocked,
                          "rules": sorted({h.rule for h in d.hits})}
                         for c, d in zip(self.cases, self.decisions)]}


def compare(left: Run, right: Run) -> dict:
    def identity(run):
        return {c.id: (c.sha256, c.expected) for c in run.cases}
    if left.origin != right.origin or identity(left) != identity(right):
        raise ValueError("incomparable evidence")
    a, b = left.measured(), right.measured()
    common = a.keys() & b.keys()
    transitions = Counter((a[k][0] == a[k][1], b[k][0] == b[k][1]) for k in common)
    wins, losses = transitions[True, False], transitions[False, True]
    p = mcnemar_exact(wins, losses) if common else None
    return {"origin": left.origin, "left": left.tool, "right": right.tool,
            "paired": len(common), "excluded": len(left.cases)-len(common),
            "left_only_correct": wins, "right_only_correct": losses,
            "both_correct": transitions[True, True], "both_wrong": transitions[False, False],
            "p_exact": str(p) if p is not None else None,
            "p": float(p) if p is not None and float(p) != 0 else None}


def synthetic(name: str, cases: tuple[Case, ...],
              predict: Callable[[tuple[Artifact, ...]], bool]) -> Run:
    """Explicitly synthetic callable API. The function never receives labels."""
    if type(cases) is not tuple or not 1 <= len(cases) <= MAX_CASES:
        raise ValueError("invalid cases")
    rows = []
    for case in cases:
        try:
            rows.append(Decision("SCORED", predict(case.artifacts)))
        except (Exception, SystemExit):
            rows.append(Decision("ERROR"))
    return Run(name, "synthetic", None, cases, tuple(rows))
