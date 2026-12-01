"""Vectorized (NumPy uint32) reimplementation of the IW Bloom hash, plus a sim-only keyed hash.

Hash parity (AGENTS.md invariant 1): `mix32`, `flow_hash` and the seed schedule
0x9e3779b9 * (i + 1) must stay bit-for-bit identical to bpf/*.c and to
scripts/bloom_attacker_sim.py. tests/test_hashing.py and tests/test_fidelity.py check this.

Byte order (invariant 2): flow fields are hashed as the eBPF program sees them, i.e. the
network-order bytes of the packet loaded into a little-endian register. Use `ip_to_bpf` /
`port_to_bpf` to convert host-order integers (10.0.0.1 == 0x0A000001, port 443 == 443)
before hashing. Equivalent to `ip_to_u32_bpf` / `port_to_u16_bpf` in the IW script on a
little-endian machine (the IW prototype's target).

The keyed hash (`keyed_positions`) is BLAKE2b and exists only in this simulator; there is
no eBPF counterpart. It models a filter whose index function is a PRF under a secret key.
"""
from __future__ import annotations

import hashlib

import numpy as np

U32 = np.uint32
SEED_MULT = 0x9E3779B9
PROTO_TCP = 6


def seeds(k: int) -> np.ndarray:
    """Per-hash seeds, identical to the eBPF seed schedule."""
    return np.array([(SEED_MULT * (i + 1)) & 0xFFFFFFFF for i in range(k)], dtype=U32)


def _u32(x) -> np.ndarray:
    # Always work on >= 1-d arrays: NumPy wraps uint32 array arithmetic silently,
    # but warns on overflow for 0-d scalars.
    return np.atleast_1d(np.asarray(x, dtype=U32))


def mix32(x) -> np.ndarray:
    x = _u32(x)
    x = x ^ (x >> U32(16))
    x = x * U32(0x7FEB352D)
    x = x ^ (x >> U32(15))
    x = x * U32(0x846CA68B)
    x = x ^ (x >> U32(16))
    return x


def port_term(sport_bpf, dport_bpf) -> np.ndarray:
    """mix32 of the packed port word, (sport << 16) | dport, as in flow_hash."""
    sp = _u32(sport_bpf) & U32(0xFFFF)
    dp = _u32(dport_bpf) & U32(0xFFFF)
    return mix32((sp << U32(16)) | dp)


def base_term(src_bpf, dst_bpf, proto=PROTO_TCP) -> np.ndarray:
    """XOR of the port-independent parts of flow_hash (before the seed)."""
    return mix32(src_bpf) ^ mix32(dst_bpf) ^ mix32(proto)


def flow_hash(src_bpf, dst_bpf, sport_bpf, dport_bpf, proto, seed) -> np.ndarray:
    """Vectorized flow_hash. All flow fields already in bpf byte order."""
    h = U32(seed) ^ mix32(src_bpf)
    h = h ^ mix32(dst_bpf)
    h = h ^ port_term(sport_bpf, dport_bpf)
    h = h ^ mix32(proto)
    return mix32(h)


def bit_positions(src_bpf, dst_bpf, sport_bpf, dport_bpf, m_bits: int, k: int,
                  proto=PROTO_TCP) -> np.ndarray:
    """Bit indices set by each flow. Returns int64 array of shape (k, N)."""
    _check_m(m_bits)
    base = base_term(src_bpf, dst_bpf, proto) ^ port_term(sport_bpf, dport_bpf)
    return positions_from_parts(base, m_bits, k)


def positions_from_parts(xor_parts: np.ndarray, m_bits: int, k: int) -> np.ndarray:
    """Given mix32(src)^mix32(dst)^mix32(port word)^mix32(proto) (any shape), return
    bit positions with a leading axis of length k. XOR is associative, so this equals
    flow_hash(..., seed_i) & (m - 1)."""
    mask = U32(m_bits - 1)
    out = np.empty((k,) + xor_parts.shape, dtype=np.int64)
    for i, s in enumerate(seeds(k)):
        out[i] = mix32(xor_parts ^ s) & mask
    return out


def _check_m(m_bits: int) -> None:
    if m_bits <= 0 or m_bits & (m_bits - 1) or m_bits % 64 or m_bits > 2**32:
        raise ValueError(f"m_bits must be a power of two, multiple of 64, <= 2^32; got {m_bits}")


# ---------------------------------------------------------------- byte-order helpers

def ip_to_bpf(ip_host) -> np.ndarray:
    """Host-order IPv4 integer(s) -> value the eBPF program hashes (byte-swapped)."""
    return _u32(ip_host).byteswap()


def port_to_bpf(port_host) -> np.ndarray:
    """Host-order port(s) -> network-order u16 as loaded by eBPF (htons)."""
    return np.atleast_1d(np.asarray(port_host, dtype=np.uint16)).byteswap().astype(U32)


def ip_str_to_host(ip: str) -> int:
    a, b, c, d = (int(x) for x in ip.split("."))
    return (a << 24) | (b << 16) | (c << 8) | d


# ---------------------------------------------------------------- 32-bit floor of the IW hash
#
# flow_hash folds the whole 5-tuple into ONE 32-bit state before the seed is applied
# (h = seed ^ mix32(src) ^ mix32(dst) ^ mix32(ports) ^ mix32(proto); return mix32(h)). Two
# flows with equal state collide on ALL k positions, so a query matches whenever its state
# equals that of any stored flow: FPR >= (#distinct stored flows) / 2^32, whatever m is.
# Verified 2026-11-30 (scan FPR == n / 2^32 at m = 2^30). Same structure in bpf/*.c.
IW_STATE_BITS = 32


def iw_state(src_bpf, dst_bpf, sport_bpf, dport_bpf, proto=PROTO_TCP) -> np.ndarray:
    """The 32-bit pre-seed state shared by all k IW hash functions."""
    return base_term(src_bpf, dst_bpf, proto) ^ port_term(sport_bpf, dport_bpf)


# ---------------------------------------------------------------- wide hash (sim-only)
#
# SIM-ONLY unkeyed "ideal" index function with a 64-bit state per hash function, so the
# full-collision floor is ~n / 2^64 (negligible). Used to show Bloom behaviour across the whole
# eps range independently of the IW hash's 32-bit floor. No eBPF counterpart.

U64 = np.uint64


def mix64(x) -> np.ndarray:
    """splitmix64 finalizer (bijective on uint64)."""
    x = np.atleast_1d(np.asarray(x, dtype=U64))
    x = (x ^ (x >> U64(30))) * U64(0xBF58476D1CE4E5B9)
    x = (x ^ (x >> U64(27))) * U64(0x94D049BB133111EB)
    return x ^ (x >> U64(31))


def wide_seeds(k: int) -> np.ndarray:
    return np.array([(0x9E3779B97F4A7C15 * (i + 1)) & 0xFFFFFFFFFFFFFFFF for i in range(k)], dtype=U64)


def wide_base(src_bpf, dst_bpf) -> np.ndarray:
    return (_u32(src_bpf).astype(U64) << U64(32)) | _u32(dst_bpf).astype(U64)


def wide_tail(sport_bpf, dport_bpf, proto=PROTO_TCP) -> np.ndarray:
    sp = _u32(sport_bpf).astype(U64) & U64(0xFFFF)
    dp = _u32(dport_bpf).astype(U64) & U64(0xFFFF)
    return (sp << U64(24)) | (dp << U64(8)) | U64(proto)


def wide_positions_from_parts(base: np.ndarray, tail: np.ndarray, m_bits: int, k: int) -> np.ndarray:
    """h_i = mix64(mix64(base ^ seed_i) ^ tail); base and tail broadcast. Returns (k, ...)."""
    mask = U64(m_bits - 1)
    shape = np.broadcast_shapes(base.shape, tail.shape)
    out = np.empty((k,) + shape, dtype=np.int64)
    for i, s in enumerate(wide_seeds(k)):
        out[i] = (mix64(mix64(base ^ s) ^ tail) & mask).astype(np.int64)
    return out


def wide_positions(src_bpf, dst_bpf, sport_bpf, dport_bpf, m_bits: int, k: int,
                   proto=PROTO_TCP) -> np.ndarray:
    _check_m(m_bits)
    return wide_positions_from_parts(wide_base(src_bpf, dst_bpf),
                                     wide_tail(sport_bpf, dport_bpf, proto), m_bits, k)


# ---------------------------------------------------------------- keyed (sim-only)

def keyed_positions(key: bytes, src_bpf, dst_bpf, sport_bpf, dport_bpf, m_bits: int, k: int,
                    proto=PROTO_TCP) -> np.ndarray:
    """SIM-ONLY keyed index function: BLAKE2b(key, flow bytes) -> k x 32-bit words -> & (m-1).

    Flow bytes are the bpf-order fields packed little-endian (src u32, dst u32, sport u16,
    dport u16, proto u8). Pure-Python loop: ~1 us per flow, so use it for insertion and for
    modest scans only. Returns int64 array of shape (k, N).
    """
    _check_m(m_bits)
    src, dst = _u32(src_bpf), _u32(dst_bpf)
    sp, dp = _u32(sport_bpf), _u32(dport_bpf)
    src, dst, sp, dp = np.broadcast_arrays(src, dst, sp, dp)
    n = src.size
    rec = np.empty(n, dtype=[("s", "<u4"), ("d", "<u4"), ("sp", "<u2"), ("dp", "<u2"), ("p", "u1")])
    rec["s"], rec["d"] = src.ravel(), dst.ravel()
    rec["sp"], rec["dp"], rec["p"] = sp.ravel(), dp.ravel(), proto
    raw = rec.tobytes()
    step = rec.itemsize
    digests = bytearray(4 * k * n)
    for j in range(n):
        digests[4 * k * j: 4 * k * (j + 1)] = hashlib.blake2b(
            raw[j * step:(j + 1) * step], digest_size=4 * k, key=key).digest()
    words = np.frombuffer(bytes(digests), dtype="<u4").reshape(n, k).T
    return (words & U32(m_bits - 1)).astype(np.int64).reshape((k,) + src.shape)
