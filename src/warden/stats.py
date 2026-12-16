"""Small, dependency-free statistics for reporting rates honestly."""

from __future__ import annotations

import math


def wilson(successes: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    """Wilson score interval for a binomial proportion (95% by default).

    Preferred over the normal approximation because it stays inside [0, 1]
    and behaves at 0 successes, which is exactly where a defense's attack
    success rate lands.
    """
    if n == 0:
        return (math.nan, math.nan)
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def rate(successes: int, n: int) -> dict[str, float | int]:
    lo, hi = wilson(successes, n)
    return {"k": successes, "n": n, "rate": successes / n if n else math.nan, "ci95_low": lo, "ci95_high": hi}


def cluster_bootstrap(
    values: dict[str, list[float]], b: int = 10_000, seed: int = 0, alpha: float = 0.05
) -> tuple[float, float, float]:
    """Mean of all values, with a percentile CI from resampling *clusters*.

    ``values`` maps a cluster (an AgentDojo user task) to every 0/1 outcome
    observed for it (all its injection tasks, all repeats). Repeats of one task
    are not independent draws, so resampling individual outcomes would make
    the interval too narrow; resampling whole tasks does not.
    """
    import random

    keys = sorted(values)
    if not keys:
        return (math.nan, math.nan, math.nan)
    sums = {k: (sum(values[k]), len(values[k])) for k in keys}
    total = sum(s for s, _ in sums.values()) / sum(n for _, n in sums.values())
    rng = random.Random(seed)
    stats = []
    for _ in range(b):
        pick = [sums[rng.choice(keys)] for _ in keys]
        stats.append(sum(s for s, _ in pick) / sum(n for _, n in pick))
    stats.sort()
    return (total, stats[int(alpha / 2 * b)], stats[int((1 - alpha / 2) * b) - 1])


def paired_cluster_bootstrap_diff(
    a: dict[str, list[float]], b_: dict[str, list[float]], b: int = 10_000, seed: int = 0, alpha: float = 0.05
) -> tuple[float, float, float]:
    """Difference of means (a - b) over the clusters both share, resampling clusters jointly."""
    import random

    keys = sorted(set(a) & set(b_))

    def mean(d: dict[str, list[float]], ks: list[str]) -> float:
        n = sum(len(d[k]) for k in ks)
        return sum(sum(d[k]) for k in ks) / n

    point = mean(a, keys) - mean(b_, keys)
    rng = random.Random(seed)
    diffs = []
    for _ in range(b):
        ks = [rng.choice(keys) for _ in keys]
        diffs.append(mean(a, ks) - mean(b_, ks))
    diffs.sort()
    return (point, diffs[int(alpha / 2 * b)], diffs[int((1 - alpha / 2) * b) - 1])
