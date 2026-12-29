"""Small, dependency-free statistics for the verifier evaluation (A-33).

- Wilson score interval for a binomial proportion (better than normal approximation at the small
  sample sizes of a pilot).
- Exact McNemar test (two-sided binomial) to compare two paired classifiers, e.g. the sandbox
  verifier against the LLM-opinion baseline on the same alerts.
"""

from __future__ import annotations

import math
from collections.abc import Sequence


def wilson(k: int, n: int, z: float = 1.96) -> dict[str, float | None]:
    """Point estimate and Wilson score interval for ``k`` successes in ``n`` trials."""
    if n < 0 or k < 0 or k > n:
        raise ValueError("need 0 <= k <= n")
    if n == 0:
        return {"point": None, "low": None, "high": None, "n": 0, "k": 0}
    p = k / n
    z2 = z * z
    denom = 1 + z2 / n
    center = (p + z2 / (2 * n)) / denom
    half = (z * math.sqrt((p * (1 - p) + z2 / (4 * n)) / n)) / denom
    return {
        "point": p,
        "low": max(0.0, center - half),
        "high": min(1.0, center + half),
        "n": n,
        "k": k,
    }


def _binom_two_sided(b: int, c: int) -> float:
    """Two-sided exact binomial p-value for ``b`` of ``n=b+c`` successes under p=0.5.

    Method of small p-values: sum the probabilities of all outcomes no more likely than the
    observed one.
    """
    n = b + c
    if n == 0:
        return 1.0
    coeffs = [math.comb(n, i) for i in range(n + 1)]
    target = coeffs[b]
    tail = sum(ci for ci in coeffs if ci <= target)
    return min(1.0, tail / float(2**n))


def mcnemar_exact(verifier_only: int, baseline_only: int) -> dict[str, float | int]:
    """Exact McNemar test on the discordant pair counts.

    ``verifier_only``: alerts the verifier got right and the baseline got wrong.
    ``baseline_only``: alerts the baseline got right and the verifier got wrong.
    Concordant pairs do not enter the test.
    """
    b, c = verifier_only, baseline_only
    return {
        "verifier_only": b,
        "baseline_only": c,
        "discordant": b + c,
        "p_value": _binom_two_sided(b, c),
    }


def accuracy(correct: int, total: int) -> dict[str, float | None]:
    return wilson(correct, total)


def mean_and_spread(values: Sequence[float]) -> dict[str, float | None]:
    """Mean and min/max of per-run values; the spread is the stability signal (A-29e)."""
    if not values:
        return {"mean": None, "min": None, "max": None, "runs": 0}
    return {
        "mean": sum(values) / len(values),
        "min": min(values),
        "max": max(values),
        "runs": len(values),
    }
