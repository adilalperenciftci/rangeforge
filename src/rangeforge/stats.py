"""Intervals for observed proportions."""

from __future__ import annotations

from math import sqrt

Z_95 = 1.959963984540054


def wilson_interval(successes: int, total: int) -> tuple[float, float] | None:
    if not 0 <= successes <= total:
        raise ValueError("successes must be between zero and total")
    if total == 0:
        return None
    p = successes / total
    z2 = Z_95 * Z_95
    denominator = 1 + z2 / total
    center = (p + z2 / (2 * total)) / denominator
    radius = Z_95 * sqrt(p * (1 - p) / total + z2 / (4 * total * total)) / denominator
    low = 0.0 if successes == 0 else max(0.0, center - radius)
    high = 1.0 if successes == total else min(1.0, center + radius)
    return low, high


def rate_with_interval(successes: int, total: int) -> str:
    bounds = wilson_interval(successes, total)
    if bounds is None:
        return "n/a"
    low, high = bounds
    return f"{successes / total:.0%} (95% CI {low:.0%}-{high:.0%})"
