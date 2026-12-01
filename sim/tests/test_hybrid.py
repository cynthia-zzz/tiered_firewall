"""Hybrid simulation: analytic counts must match real hash-scan counts in distribution."""
import numpy as np
import pytest
from scipy import stats

from sim import attacks
from sim.states import BloomState


@pytest.mark.parametrize("m_bits", [1 << 11, 1 << 13, 1 << 16])   # high, mid, low eps
def test_scan_matches_analytic(small_wl, m_bits):
    st = BloomState("rotating", small_wl, m_bits, 3, 2, np.random.default_rng(5))
    cand = attacks.z1_candidates(small_wl, 100)
    rng = np.random.default_rng(6)
    idx = attacks.stratified_scan_index(cand.label, 600, rng)
    x_scan = st.scan(cand.src_ip[idx], cand.dst_ip[idx], cand.dport[idx])
    x_an = st.analytic(cand.c[idx], rng)
    lab, c = cand.label[idx], cand.c[idx]
    assert (x_scan[lab] >= c[lab]).all()                       # no false negatives
    for sel, shift in ((~lab, 0), (lab, c[lab])):
        a, b = x_scan[sel] - shift, x_an[sel] - shift
        assert stats.ks_2samp(a, b).pvalue > 1e-3, (m_bits, st.eps, a.mean(), b.mean())
