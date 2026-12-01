"""Bloom filters for the simulator: single filter (IW hash or sim-only keyed hash) and a
rotating set of k_f filters (one per epoch; the attacker sees all live filters).

Bits are packed little-endian into uint8 (bit b = byte b >> 3, bit b & 7), which is the
same layout as the eBPF u64 words (bit b = word b >> 6, offset b & 63) viewed as bytes on a
little-endian machine; `to_words` returns that view. Packed storage keeps a 2^27-bit filter
at 16 MiB.
"""
from __future__ import annotations

from itertools import combinations

import numpy as np

from sim import hashing as H


def _popcount(a: np.ndarray) -> int:
    return int(np.bitwise_count(a).sum())


HASH_KINDS = ("iw", "wide", "keyed")


class BloomFilter:
    """hash_kind: "iw" (prototype hash, 32-bit state), "wide" (sim-only 64-bit state),
    "keyed" (sim-only BLAKE2b PRF; requires key)."""

    def __init__(self, m_bits: int, k: int, key: bytes | None = None, hash_kind: str | None = None):
        H._check_m(m_bits)
        self.m_bits, self.k, self.key = m_bits, k, key
        self.hash_kind = hash_kind or ("keyed" if key is not None else "iw")
        assert self.hash_kind in HASH_KINDS and (self.hash_kind == "keyed") == (key is not None)
        self.packed = np.zeros(m_bits // 8, dtype=np.uint8)
        self.n_inserted = 0

    def positions(self, src_bpf, dst_bpf, sport_bpf, dport_bpf) -> np.ndarray:
        """Bit positions (k, N) under the filter's own index function."""
        if self.hash_kind == "iw":
            return H.bit_positions(src_bpf, dst_bpf, sport_bpf, dport_bpf, self.m_bits, self.k)
        if self.hash_kind == "wide":
            return H.wide_positions(src_bpf, dst_bpf, sport_bpf, dport_bpf, self.m_bits, self.k)
        return H.keyed_positions(self.key, src_bpf, dst_bpf, sport_bpf, dport_bpf, self.m_bits, self.k)

    def insert(self, src_bpf, dst_bpf, sport_bpf, dport_bpf) -> None:
        pos = self.positions(src_bpf, dst_bpf, sport_bpf, dport_bpf).ravel()
        np.bitwise_or.at(self.packed, pos >> 3, (1 << (pos & 7)).astype(np.uint8))
        self.n_inserted += self.n_flows_in(pos)

    def n_flows_in(self, pos_flat) -> int:
        return len(pos_flat) // self.k

    def test(self, pos: np.ndarray) -> np.ndarray:
        """Bit values (bool) at positions of any shape."""
        return ((self.packed[pos >> 3] >> (pos & 7).astype(np.uint8)) & 1).astype(bool)

    def contains_positions(self, pos: np.ndarray) -> np.ndarray:
        """pos: (k, ...) -> bool (...): all k bits set."""
        return self.test(pos).all(axis=0)

    @property
    def bits(self) -> np.ndarray:
        """Unpacked bool view (m_bits bytes): for tests / small filters only."""
        return np.unpackbits(self.packed, bitorder="little").astype(bool)

    @property
    def fill(self) -> float:
        return _popcount(self.packed) / self.m_bits

    @property
    def eps_from_fill(self) -> float:
        """Bloom term an attacker can compute from the snapshot alone: fill^k (random,
        independent positions). Excludes the IW hash's 32-bit collision floor."""
        return self.fill ** self.k

    @property
    def n_hat(self) -> float:
        """Cardinality estimate from the snapshot: -(m/k) ln(1 - fill)."""
        f = self.fill
        return float("inf") if f >= 1.0 else -(self.m_bits / self.k) * np.log1p(-f)

    def eps_formula(self) -> float:
        """Textbook (1 - e^{-kn/m})^k for the number of flows inserted."""
        return (1.0 - np.exp(-self.k * self.n_inserted / self.m_bits)) ** self.k

    def to_words(self) -> np.ndarray:
        return self.packed.view("<u8")


class RotatingBloom:
    """k_f filters of m_bits each; flows of epoch e go to filter e % k_f.

    In E2 the window W = k_f * epoch_s, so every epoch in W has its own live filter and
    nothing has been rotated out. A query matches if ANY live filter matches.
    """

    def __init__(self, m_bits: int, k: int, k_f: int, key: bytes | None = None,
                 hash_kind: str | None = None):
        self.filters = [BloomFilter(m_bits, k, key, hash_kind) for _ in range(k_f)]
        self.m_bits, self.k, self.k_f, self.key = m_bits, k, k_f, key
        self.hash_kind = self.filters[0].hash_kind

    def insert(self, epoch: np.ndarray, src_bpf, dst_bpf, sport_bpf, dport_bpf) -> None:
        src, dst, sp, dp = np.broadcast_arrays(*(np.atleast_1d(a) for a in
                                                 (src_bpf, dst_bpf, sport_bpf, dport_bpf)))
        slot = np.asarray(epoch) % self.k_f
        for i, f in enumerate(self.filters):
            sel = slot == i
            if sel.any():
                f.insert(src[sel], dst[sel], sp[sel], dp[sel])

    @property
    def n_per_filter(self) -> list[int]:
        return [f.n_inserted for f in self.filters]

    @property
    def fills(self) -> list[float]:
        return [f.fill for f in self.filters]

    @property
    def eps_from_fill(self) -> float:
        """Union FPR of the live filters for a uniformly random query, computed exactly from
        this snapshot by inclusion-exclusion over the filters' actual bit intersections:
            P(any match) = sum_{T nonempty} (-1)^{|T|+1} (frac. of bits set in all of T)^k.
        (All filters share the index function, so a query hits the same k positions in each.)
        Do NOT use 1 - prod(1 - fill_i^k): it assumes the filters' bit sets are independent,
        and at high fill the realized overlap noise makes it visibly wrong (smoke run,
        2026-11-29: 0.9758 vs empirical 0.9739)."""
        total = 0.0
        for r in range(1, len(self.filters) + 1):
            for T in combinations(self.filters, r):
                inter = T[0].packed.copy()
                for f in T[1:]:
                    inter &= f.packed
                total += (-1) ** (r + 1) * (_popcount(inter) / self.m_bits) ** self.k
        return total

    @property
    def eps_floor(self) -> float:
        """Full-collision floor q: IW hash only (32-bit state), q = n_hat_total / 2^32 with the
        attacker-computable cardinality estimate. 0 for the wide / keyed hashes."""
        if self.hash_kind != "iw":
            return 0.0
        return min(1.0, sum(f.n_hat for f in self.filters) / 2.0 ** H.IW_STATE_BITS)

    @property
    def eps_true(self) -> float:
        """FPR of a uniformly random query against the union of live filters:
        q + (1 - q) * eps_bloom. This is the perimeter leak rate and the eps the attacker uses."""
        q = self.eps_floor
        return q + (1.0 - q) * self.eps_from_fill

    def eps_formula(self) -> float:
        return float(1.0 - np.prod([1.0 - f.eps_formula() for f in self.filters]))

    def contains_positions(self, pos: np.ndarray) -> np.ndarray:
        """All filters share m and the index function, so one set of positions serves all."""
        out = self.filters[0].contains_positions(pos)
        for f in self.filters[1:]:
            out |= f.contains_positions(pos)
        return out


def predicted_bloom_eps(n_per_filter, m_bits: int, k: int) -> float:
    """Expected union Bloom term from the textbook formula (independent filters)."""
    return float(1.0 - np.prod([1.0 - (1.0 - np.exp(-k * n / m_bits)) ** k for n in n_per_filter]))


def predicted_union_eps(n_per_filter, m_bits: int, k: int, hash_kind: str = "iw") -> float:
    """Expected union FPR incl. the IW 32-bit floor (if hash_kind == "iw"). Used only to
    CHOOSE m / background load before building; results report eps_actual from the snapshot."""
    eb = predicted_bloom_eps(n_per_filter, m_bits, k)
    q = min(1.0, float(np.sum(n_per_filter)) / 2.0 ** H.IW_STATE_BITS) if hash_kind == "iw" else 0.0
    return q + (1.0 - q) * eb
