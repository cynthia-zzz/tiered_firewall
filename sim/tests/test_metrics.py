import numpy as np
from scipy.stats import rankdata
from sklearn.metrics import roc_auc_score

from sim import attacks, metrics

rng = np.random.default_rng(0)


def test_auc_matches_sklearn_with_ties_and_infs():
    for _ in range(20):
        n = 500
        label = rng.random(n) < 0.2
        s = rng.integers(0, 6, n).astype(float)          # heavy ties
        s[rng.random(n) < 0.2] = -np.inf
        s[rng.random(n) < 0.05] = np.inf
        # sklearn rejects inf; rank-transform preserves order and ties
        want = roc_auc_score(label, rankdata(s, method="dense"))
        assert np.isclose(metrics.auc(s, label), want)


def test_auc_basic_cases():
    lab = np.array([1, 1, 0, 0], bool)
    assert metrics.auc(np.array([3., 2, 1, 0]), lab) == 1.0
    assert metrics.auc(np.array([0., 0, 0, 0]), lab) == 0.5
    assert metrics.auc(np.array([-np.inf, 1, -np.inf, 0]), lab) == 0.625  # (0.5 + 1 + 1 + 1)/4


def test_at_fpr_threshold_strictly_above():
    neg = np.arange(100, dtype=float)                   # 99th pct (inverted cdf) = 98
    pos = np.array([98.0, 99.5, 200.0])
    s = np.concatenate([neg, pos])
    lab = np.r_[np.zeros(100, bool), np.ones(3, bool)]
    r = metrics.at_fpr(s, lab, 0.01)
    assert r["threshold"] == 98.0
    assert r["achieved_fpr"] == 0.01                    # only 99 > 98
    assert r["recall"] == 2 / 3 and r["precision"] == 2 / 3
    assert r["ties_pos"] == 1 and r["ties_neg"] == 1


def test_at_fpr_all_ties():
    s = np.full(200, -np.inf)
    lab = np.r_[np.zeros(190, bool), np.ones(10, bool)]
    r = metrics.at_fpr(s, lab)
    assert r["achieved_fpr"] == 0 and r["recall"] == 0 and np.isnan(r["precision"])
    assert r["ties_neg"] == 190 and r["ties_pos"] == 10


def test_precision_at_top_expected_under_ties():
    # 50 positives above the cutoff; 50 more slots from a tied block of 200 with 100 positives
    s = np.r_[np.full(50, 5.0), np.full(200, 1.0)]
    lab = np.r_[np.ones(50, bool), np.arange(200) < 100]
    assert metrics.precision_at_top(s, lab, 100) == (50 + 50 * 0.5) / 100
    # identical scores -> identical value (the old sampled version could differ)
    assert metrics.precision_at_top(s.copy(), lab, 100) == metrics.precision_at_top(s, lab, 100)
    # no ties: plain precision
    s2 = np.arange(10, dtype=float)
    lab2 = np.arange(10) >= 7
    assert metrics.precision_at_top(s2, lab2, 3) == 1.0
    # matches the Monte Carlo average of random tie-breaks
    r = np.random.default_rng(3)
    s3 = r.integers(0, 4, 400).astype(float)
    lab3 = r.random(400) < 0.3
    mc = np.mean([lab3[np.lexsort((r.random(400), -s3))[:100]].mean() for _ in range(4000)])
    assert abs(mc - metrics.precision_at_top(s3, lab3, 100)) < 0.005


def test_state_llr_c1_alternative():
    x = np.array([0, 1, 5])
    out = attacks.state_llr(x, 1e-3, 1000, 3)
    assert out[0] == -np.inf
    assert np.allclose(out[1:], np.log(x[1:] / (1000 * 1e-3)))
    ex = attacks.state_llr(x, 0.0, 1000, 3)
    assert ex[0] == -np.inf and np.isinf(ex[1:]).all() and (ex[1:] > 0).all()
    assert (attacks.state_llr(None, np.nan, 1000, 4) == 0).all()
