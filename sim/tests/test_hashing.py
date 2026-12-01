"""Hash parity: sim/hashing.py (vectorized) == scripts/bloom_attacker_sim.py (scalar IW hash),
and the vectorized hash alone reproduces every saved bpftool dump.

Run from the repo root:  python -m pytest sim/tests -v
"""
import glob
import importlib.util
import json
import os
import re
import socket
import struct

import numpy as np
import pytest

from sim import hashing as H

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DUMPS = sorted(glob.glob(os.path.join(REPO, "test_outputs", "test_bloom_configs", "bloom_*.json")))


def _load_iw_sim():
    path = os.path.join(REPO, "scripts", "bloom_attacker_sim.py")
    spec = importlib.util.spec_from_file_location("iw_sim", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


iw = _load_iw_sim()
rng = np.random.default_rng(12345)
N = 3000
SRC = rng.integers(0, 2**32, N, dtype=np.uint64).astype(np.uint32)
DST = rng.integers(0, 2**32, N, dtype=np.uint64).astype(np.uint32)
SP = rng.integers(0, 2**16, N).astype(np.uint32)
DP = rng.integers(0, 2**16, N).astype(np.uint32)
PROTO = rng.choice([6, 17], N).astype(np.uint32)


def test_seeds_match_schedule():
    assert [int(s) for s in H.seeds(5)] == [(0x9E3779B9 * (i + 1)) & 0xFFFFFFFF for i in range(5)]


def test_mix32_matches_scalar():
    xs = np.concatenate([SRC, np.array([0, 1, 0xFFFFFFFF, 0x80000000], dtype=np.uint32)])
    got = H.mix32(xs)
    assert [int(g) for g in got] == [iw.mix32(int(x)) for x in xs]


@pytest.mark.parametrize("k", [1, 3, 5])
def test_flow_hash_matches_scalar(k):
    for seed in H.seeds(k):
        got = H.flow_hash(SRC, DST, SP, DP, PROTO, seed)
        want = [iw.flow_hash((int(a), int(b), int(c), int(d), int(p)), int(seed))
                for a, b, c, d, p in zip(SRC, DST, SP, DP, PROTO)]
        assert [int(g) for g in got] == want


@pytest.mark.parametrize("m_bits", [2**10, 2**12, 2**20, 2**32])
def test_bit_positions_match_scalar(m_bits):
    got = H.bit_positions(SRC, DST, SP, DP, m_bits, 3, proto=6)
    want = np.array([iw.bloom_bit_positions((int(a), int(b), int(c), int(d), 6), m_bits, 3)
                     for a, b, c, d in zip(SRC, DST, SP, DP)]).T
    assert np.array_equal(got, want)


def test_scan_parts_equal_full_hash():
    # Scan path: base per candidate, port term per source port, XOR-combined.
    sports = np.arange(32768, 32768 + 500, dtype=np.uint32)
    sp_bpf, dp_bpf = H.port_to_bpf(sports), H.port_to_bpf(443)
    base = H.base_term(SRC[:7], DST[:7])
    parts = base[:, None] ^ H.port_term(sp_bpf, dp_bpf)[None, :]
    got = H.positions_from_parts(parts, 2**16, 3)
    for j in range(7):
        want = H.bit_positions(SRC[j], DST[j], sp_bpf, dp_bpf, 2**16, 3)
        assert np.array_equal(got[:, j, :], want)


def test_byte_order_helpers_match_iw():
    ips = rng.integers(0, 2**32, 200, dtype=np.uint64)
    for ip in ips:
        s = socket.inet_ntoa(struct.pack(">I", int(ip)))
        assert H.ip_str_to_host(s) == int(ip)
        assert int(H.ip_to_bpf(int(ip))[0]) == iw.ip_to_u32_bpf(s)
    for p in [0, 1, 80, 443, 8080, 32768, 60999, 65535]:
        assert int(H.port_to_bpf(p)[0]) == iw.port_to_u16_bpf(p)


def test_bad_m_rejected():
    for m in [0, 100, 2**12 + 64, 2**33]:
        with pytest.raises(ValueError):
            H.bit_positions(SRC[:1], DST[:1], SP[:1], DP[:1], m, 3)


@pytest.mark.parametrize("path", DUMPS, ids=[os.path.basename(p) for p in DUMPS])
def test_vectorized_hash_reproduces_dump(path):
    with open(path) as f:
        entries = json.load(f)
    m_bits = len(entries) * 64
    n = int(re.search(r"n(\d+)(?:_check)?\.json$", os.path.basename(path)).group(1))
    words = np.zeros(len(entries), dtype=np.uint64)
    for e in entries:
        words[int(e["key"])] = np.uint64(int(e["value"]))
    dump_bits = np.unpackbits(words.view(np.uint8), bitorder="little").astype(bool)

    # IW insertion workload: 10.0.0.1:10000.. -> 10.0.0.2:8080
    src = H.ip_to_bpf(H.ip_str_to_host("10.0.0.1"))
    dst = H.ip_to_bpf(H.ip_str_to_host("10.0.0.2"))
    sp = H.port_to_bpf(np.arange(10000, 10000 + n))
    pos = H.bit_positions(src, dst, sp, H.port_to_bpf(8080), m_bits, 3)
    pred = np.zeros(m_bits, dtype=bool)
    pred[pos.ravel()] = True
    assert np.array_equal(pred, dump_bits)


def test_keyed_positions_properties():
    k1, k2 = b"k" * 32, b"j" * 32
    a = H.keyed_positions(k1, SRC[:200], DST[:200], SP[:200], DP[:200], 2**16, 3)
    b = H.keyed_positions(k1, SRC[:200], DST[:200], SP[:200], DP[:200], 2**16, 3)
    c = H.keyed_positions(k2, SRC[:200], DST[:200], SP[:200], DP[:200], 2**16, 3)
    assert a.shape == (3, 200)
    assert np.array_equal(a, b)                      # deterministic
    assert (a != c).mean() > 0.99                    # key matters
    assert a.min() >= 0 and a.max() < 2**16
    unkeyed = H.bit_positions(SRC[:200], DST[:200], SP[:200], DP[:200], 2**16, 3, proto=6)
    assert (a != unkeyed).mean() > 0.99              # not the IW hash
