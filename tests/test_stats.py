import math

from warden.stats import rate, wilson


def test_wilson_known_values():
    lo, hi = wilson(0, 144)
    assert lo == 0.0 and math.isclose(hi, 0.0260, abs_tol=5e-4)
    lo, hi = wilson(8, 16)
    assert math.isclose(lo, 0.280, abs_tol=1e-3) and math.isclose(hi, 0.720, abs_tol=1e-3)


def test_rate():
    r = rate(3, 12)
    assert r["k"] == 3 and r["n"] == 12 and r["rate"] == 0.25 and r["ci95_low"] < 0.25 < r["ci95_high"]
    assert math.isnan(rate(0, 0)["rate"])
