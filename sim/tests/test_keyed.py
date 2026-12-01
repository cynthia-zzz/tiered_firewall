"""Keyed states. C2 (key leaked): exact test (attacker counts == filter's own answers, checked
against an independent per-port implementation) + statistical test (AUCs match the unkeyed
rotating filter within seed spread). C1 (key not leaked): wrong-key attacker learns ~nothing."""
import numpy as np

from sim import attacks, hashing as H, metrics
from sim.states import BloomState


def _cands(wl):
    return attacks.z1_candidates(wl, 100)


def test_c2_scan_equals_filter_own_answers(small_wl):
    st = BloomState("keyed_c2", small_wl, 1 << 14, 3, 2, np.random.default_rng(1))
    cand = _cands(small_wl)
    idx = np.concatenate([np.flatnonzero(cand.label)[:4], np.flatnonzero(~cand.label)[:4]])
    got = st.scan(cand.src_ip[idx], cand.dst_ip[idx], cand.dport[idx])
    # independent implementation: per-port keyed positions with the FILTER's key
    sports = np.arange(small_wl.port_lo, small_wl.port_hi + 1)
    for j, i in enumerate(idx):
        pos = H.keyed_positions(st.filter_key, H.ip_to_bpf(cand.src_ip[i]), H.ip_to_bpf(cand.dst_ip[i]),
                                H.port_to_bpf(sports), H.port_to_bpf(cand.dport[i]), st.bf.m_bits, 3)
        want = sum(f.contains_positions(pos) for f in st.bf.filters).astype(bool).sum()
        assert got[j] == want
    # no false negatives: every true edge matches at least its c inserted ports
    assert (got[:4] >= cand.c[idx[:4]]).all()
    assert np.array_equal(got, st.own_membership_count(cand.src_ip[idx], cand.dst_ip[idx], cand.dport[idx]))


def _state_auc(kind, wl, m_bits, seed, n_each=150):
    st = BloomState(kind, wl, m_bits, 3, 2, np.random.default_rng(seed))
    cand = _cands(wl)
    rng = np.random.default_rng(seed + 1000)
    idx = attacks.stratified_scan_index(cand.label, 2 * n_each, rng)
    x = st.scan(cand.src_ip[idx], cand.dst_ip[idx], cand.dport[idx])
    s = attacks.state_llr(x, st.eps, wl.S, len(idx))
    return metrics.auc(s, cand.label[idx]), st.eps


def test_c1_wrong_key_learns_nothing(small_wl):
    # m chosen so the unkeyed attacker clearly gains (eps ~ 1e-3 at S = 2000)
    aucs = [_state_auc("keyed_c1", small_wl, 1 << 16, s)[0] for s in range(3)]
    assert all(abs(a - 0.5) < 0.08 for a in aucs), aucs
    assert abs(np.mean(aucs) - 0.5) < 0.05


def test_c2_statistically_equals_unkeyed(small_wl):
    m = 1 << 15
    c2 = [_state_auc("keyed_c2", small_wl, m, s) for s in range(4)]
    rot = [_state_auc("rotating", small_wl, m, s) for s in range(4)]
    a_c2, a_rot = np.array([a for a, _ in c2]), np.array([a for a, _ in rot])
    e_c2, e_rot = np.array([e for _, e in c2]), np.array([e for _, e in rot])
    assert a_rot.mean() > 0.6                       # the setting is informative
    spread = max(a_c2.std(ddof=1), a_rot.std(ddof=1), 0.01)
    assert abs(a_c2.mean() - a_rot.mean()) < 3 * spread, (a_c2, a_rot)
    assert abs(e_c2.mean() / e_rot.mean() - 1) < 0.1
