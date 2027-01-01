import math
import runpy
import unittest
from pathlib import Path

compare = runpy.run_path(str(Path(__file__).resolve().parents[1] / "crates/wind-test/benches/paired.py"))["compare"]


class PairedTests(unittest.TestCase):
    def test_resample_whole_rounds(self):
        for value in compare([(1, 2), (100, 200)]):
            self.assertAlmostEqual(value, 2)
        mean, low, high = compare([(1, 2), (10, 5)])
        self.assertAlmostEqual(mean, 1)
        self.assertAlmostEqual(low, 0.5)
        self.assertAlmostEqual(high, 2)

    def test_invalid_measurements(self):
        for rounds in [[], [(1, 2)], [(1, 2), (0, 1)], [(1, 2), (1, math.inf)]]:
            with self.assertRaises(ValueError):
                compare(rounds)
