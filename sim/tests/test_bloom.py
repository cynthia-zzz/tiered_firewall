import glob
import json
import os

import numpy as np
import pytest

from sim import hashing as H
from sim.bloom import BloomFilter, RotatingBloom

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
rng = np.random.default_rng(99)


def _rand_flows(n):
    r = lambda hi: rng.integers(0, hi, n, dtype=np.uint64).astype(np.uint32)  # noqa: E731
    return r(2**32), r(2**32), r(2**16), r(2**16)


def test_to_words_matches_bpftool_dump():
    path = os.path.join(REPO, "test_outputs", "test_bloom_configs", "bloom_m12_n1000_check.json")
    entries = json.load(open(path))
    want = np.zeros(len(entries), dtype=np.uint64)
    for e in entries:
        want[int(e["key"])] = np.uint64(int(e["value"]))
    bf = BloomFilter(len(entries) * 64, 3)
    bf.insert(H.ip_to_bpf(H.ip_str_to_host("10.0.0.1")), H.ip_to_bpf(H.ip_str_to_host("10.0.0.2")),
              H.port_to_bpf(np.arange(10000, 11000)), H.port_to_bpf(8080))
    assert np.array_equal(bf.to_words(), want)


@pytest.mark.parametrize("m,n", [(16384, 2000), (16384, 8000)])
def test_single_filter_fill_estimate(m, n):
    bf = BloomFilter(m, 3)
    bf.insert(*_rand_flows(n))
    emp = bf.contains_positions(bf.positions(*_rand_flows(1_000_000))).mean()
    se = np.sqrt(emp * (1 - emp) / 1_000_000)
    assert abs(emp - bf.eps_from_fill) < 5 * se


@pytest.mark.parametrize("m,n", [(16384, 3000), (16384, 15000), (65536, 20000)])
def test_rotating_union_eps_exact_from_snapshot(m, n):
    rb = RotatingBloom(m, 3, 2)
    rb.insert(rng.integers(0, 2, n), *_rand_flows(n))
    N = 2_000_000
    q = _rand_flows(N)
    emp = rb.contains_positions(H.bit_positions(*q, m, 3)).mean()
    se = np.sqrt(emp * (1 - emp) / N)
    assert abs(emp - rb.eps_from_fill) < 5 * se


def test_rotating_routes_epochs_and_no_false_negatives():
    rb = RotatingBloom(1 << 16, 3, 2)
    s, d, sp, dp = _rand_flows(500)
    ep = rng.integers(0, 2, 500)
    rb.insert(ep, s, d, sp, dp)
    assert rb.n_per_filter == [int((ep == 0).sum()), int((ep == 1).sum())]
    assert rb.contains_positions(H.bit_positions(s, d, sp, dp, 1 << 16, 3)).all()
    assert rb.filters[0].contains_positions(H.bit_positions(s[ep == 0], d[ep == 0], sp[ep == 0],
                                                            dp[ep == 0], 1 << 16, 3)).all()
