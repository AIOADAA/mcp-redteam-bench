"""Paired binary outcomes, fixed 95% Wilson intervals and exact binomial tails."""
from __future__ import annotations

from decimal import Decimal, ROUND_HALF_EVEN, localcontext
from fractions import Fraction

Z95 = Decimal("1.95996398454005423552")


def count(value: int) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("expected a nonnegative integer")
    return value


def wilson95(k: int, n: int) -> tuple[Decimal, Decimal]:
    """Two-sided Wilson score interval, no continuity correction."""
    if count(k) > count(n) or n == 0:
        raise ValueError("require 0 <= k <= n and n > 0")
    with localcontext() as ctx:
        ctx.prec = 52
        a, b, z = Decimal(k), Decimal(n), Z95
        z2 = z*z
        center = a + z2/2
        half = z * (a*(b-a)/b + z2/4).sqrt()
        return (Decimal(0) if k == 0 else (center-half)/(b+z2),
                Decimal(1) if k == n else (center+half)/(b+z2))


def mcnemar(b: int, c: int) -> Fraction:
    """Two-sided conditional exact p. b and c are discordant counts only."""
    n = count(b) + count(c)
    if n > 100_000:
        raise ValueError("discordant count exceeds exact calculation limit")
    term = total = 1
    for i in range(1, min(b, c)+1):
        term = term * (n-i+1) // i
        total += term
    return min(Fraction(1), Fraction(2*total, 1 << n))


def fixed(value: Decimal | Fraction, places: int = 12) -> str:
    with localcontext() as ctx:
        ctx.prec = 52
        if isinstance(value, Fraction):
            value = Decimal(value.numerator) / Decimal(value.denominator)
        return format(value.quantize(Decimal(1).scaleb(-places), rounding=ROUND_HALF_EVEN), "f")


def rate(k: int, n: int) -> dict:
    if count(k) == count(n) == 0:
        return {"k": 0, "n": 0, "estimate": None, "wilson95": None}
    lo, hi = wilson95(k, n)
    return {"k": k, "n": n, "estimate": fixed(Fraction(k, n)),
            "wilson95": [fixed(lo), fixed(hi)]}


def flags(xs) -> tuple[bool, ...]:
    seq = tuple(xs)
    if not seq or any(type(x) is not bool for x in seq):
        raise ValueError("expected a nonempty binary vector")
    return seq


def strict_pairs(correct) -> tuple[bool, ...]:
    values = flags(correct)
    return tuple(a and b for a, b in zip(values[::2], values[1::2], strict=True))


def paired(left, right) -> dict:
    """Compare correctness on identical ordered units, never predictions alone."""
    pairs = list(zip(flags(left), flags(right), strict=True))
    a = pairs.count((True, True))
    b = pairs.count((True, False))
    c = pairs.count((False, True))
    d = pairs.count((False, False))
    p = mcnemar(b, c)
    return {"both_correct": a, "left_only": b, "right_only": c, "both_wrong": d,
            "n": len(pairs), "p_exact": str(p), "p": fixed(p)}


def summarize(truth, predictions) -> dict:
    truth, predictions = flags(truth), flags(predictions)
    pairs = list(zip(truth, predictions, strict=True))
    tp, tn = pairs.count((True, True)), pairs.count((False, False))
    fn, fp = pairs.count((True, False)), pairs.count((False, True))
    correct = [a == b for a, b in pairs]
    whole = strict_pairs(correct)
    return {"tp": tp, "tn": tn, "fn": fn, "fp": fp,
            "accuracy": rate(tp+tn, len(pairs)), "recall": rate(tp, tp+fn),
            "specificity": rate(tn, tn+fp), "precision": rate(tp, tp+fp),
            "pair_success": rate(sum(whole), len(whole))}
