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


def test_cluster_bootstrap_brackets_the_mean_and_is_wider_than_naive():
    from warden.stats import cluster_bootstrap

    # Five tasks: two always fail, three always succeed, each seen 30 times.
    values = {f"t{i}": [1.0 if i < 3 else 0.0] * 30 for i in range(5)}
    mean, lo, hi = cluster_bootstrap(values, b=2000)
    assert mean == 0.6 and lo < 0.6 < hi
    naive_lo, naive_hi = wilson(90, 150)
    assert hi - lo > naive_hi - naive_lo  # 150 outcomes, but really only 5 independent tasks


def test_paired_diff_of_identical_arms_is_zero():
    from warden.stats import paired_cluster_bootstrap_diff

    values = {f"t{i}": [float(i % 2)] * 3 for i in range(10)}
    assert paired_cluster_bootstrap_diff(values, values, b=500) == (0.0, 0.0, 0.0)
