"""Read baseline,candidate throughput pairs from stdin, one matched round per row."""

import csv
import math
import random
import statistics
import sys


def compare(rounds):
    ratios = []
    for baseline, candidate in rounds:
        if not all(math.isfinite(x) and x > 0 for x in (baseline, candidate)):
            raise ValueError("expected finite positive throughput")
        ratios.append(math.log(candidate) - math.log(baseline))
    if len(ratios) < 2:
        raise ValueError("expected at least two matched rounds")
    rng = random.Random(0)
    samples = sorted(statistics.fmean(rng.choices(ratios, k=len(ratios))) for _ in range(10_000))
    return tuple(map(math.exp, (statistics.fmean(ratios), samples[249], samples[9749])))


if __name__ == "__main__":
    estimate, low, high = compare(map(float, row) for row in csv.reader(sys.stdin))
    print(f"candidate/baseline {estimate:.4f}x (95% bootstrap CI {low:.4f}–{high:.4f})")
