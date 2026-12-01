"""The IW hash's 32-bit collision floor: FPR = q + (1 - q) eps_bloom with q = n / 2^32,
and the sim-only wide hash has no such floor."""
import numpy as np
import pytest

from sim import hashing as H
from sim.bloom import RotatingBloom
from sim.states import BloomState

S = 28232


def _filled(hash_kind, n, m, seed=0):
    rng = np.random.default_rng(seed)
    r = lambda N: rng.integers(0, 2**32, N, dtype=np.uint64).astype(np.uint32)  # noqa: E731
    rb = RotatingBloom(m, 3, 2, hash_kind=hash_kind)
    rb.insert(rng.integers(0, 2, n), r(n), r(n), H.port_to_bpf(rng.integers(32768, 61000, n)),
              H.port_to_bpf(np.full(n, 443)))
    st = BloomState.__new__(BloomState)
    st.kind, st.S, st.lo, st.hi, st.attacker_key, st.bf = "rotating", S, 32768, 60999, None, rb
    return rb, st, r


@pytest.mark.parametrize("hash_kind", ["iw", "wide"])
def test_floor_present_only_for_iw(hash_kind):
    n, m = 300_000, 2**28                     # Bloom term ~1e-8: the floor dominates for IW
    rb, st, r = _filled(hash_kind, n, m)
    x = st.scan(r(300), r(300), np.full(300, 443))
    emp = x.sum() / (300 * S)
    if hash_kind == "iw":
        q = n / 2**32
        assert rb.eps_floor == pytest.approx(q, rel=0.01)
        assert emp == pytest.approx(rb.eps_true, rel=0.15)         # ~2500 expected matches
    else:
        assert rb.eps_floor == 0.0
        assert emp < 5e-6 and rb.eps_true < 1e-6


def test_wide_hash_no_false_negatives():
    rng = np.random.default_rng(1)
    r = lambda N: rng.integers(0, 2**32, N, dtype=np.uint64).astype(np.uint32)  # noqa: E731
    s, d, sp, dp = r(500), r(500), r(500) & 0xFFFF, r(500) & 0xFFFF
    rb = RotatingBloom(2**16, 3, 2, hash_kind="wide")
    rb.insert(rng.integers(0, 2, 500), s, d, sp, dp)
    assert rb.contains_positions(H.wide_positions(s, d, sp, dp, 2**16, 3)).all()
