"""Firewall states as seen by the attacker after compromise, all built from one window W.

  exact     exact log of ALL flows in W (upper bound; not live-connections-only).
            Attacker sees the true connection count c of every edge.
  rotating  k_f rotating Bloom filters, IW hash (public). Attacker queries all live filters.
            The IW hash has a 32-bit state, so its FPR has a floor ~ n / 2^32 (see hashing.py).
  rotating_wide  same, but with a SIM-ONLY 64-bit-state hash (no practical floor): the ideal
            Bloom filter across the whole eps range.
  keyed_c1  same filters under a secret-key PRF (sim-only BLAKE2b); key NOT leaked (C1).
            Modelled as an attacker who scans with a wrong (random) key.
  keyed_c2  keyed filters, key leaked with the snapshot (C2): attacker scans with the real key.
  none      nothing stored (Z-only lower bound).

The IW filter (no rotation) is omitted from E2: built from the single window W it is
identical to `rotating`. Its difference (retained history, saturation) belongs to E6.

Every Bloom-type state exposes:
  eps          FPR of a random query against the union of live filters, from the snapshot:
               q + (1 - q) * eps_bloom, eps_bloom by inclusion-exclusion over the filters'
               bit intersections, q = n_hat / 2^32 for the IW hash (0 otherwise).
               Attacker-computable; used in its likelihood ratio and in analytic draws.
  scan(...)    exact match count over all S source ports for given candidates (real hashing).
  analytic(c)  hybrid-sim draw of that count: c + Binomial(S - c, eps) when the attacker
               holds the index function (rotating, keyed_c2); Binomial(S, eps) for keyed_c1.
"""
from __future__ import annotations

import numpy as np

from sim import hashing as H
from sim.bloom import RotatingBloom
from sim.workload import Workload

BLOOM_KINDS = ("rotating", "rotating_wide", "keyed_c1", "keyed_c2")
ALL_KINDS = ("exact",) + BLOOM_KINDS + ("none",)


class ExactState:
    kind = "exact"
    eps = 0.0

    def meta(self) -> dict:
        return {"eps_actual": 0.0, "eps_formula": 0.0}


class NoneState:
    kind = "none"
    eps = float("nan")

    def meta(self) -> dict:
        return {"eps_actual": float("nan"), "eps_formula": float("nan")}


class BloomState:
    def __init__(self, kind: str, wl: Workload, m_bits: int, k: int, k_f: int,
                 rng: np.random.Generator):
        assert kind in BLOOM_KINDS
        self.kind, self.S = kind, wl.S
        self.lo, self.hi = wl.port_lo, wl.port_hi
        key = rng.bytes(32) if kind.startswith("keyed") else None
        self.filter_key = key
        # C1: the attacker does not have the key; it scans with an independent random key.
        self.attacker_key = rng.bytes(32) if kind == "keyed_c1" else key
        hash_kind = {"rotating": "iw", "rotating_wide": "wide"}.get(kind, "keyed")
        self.bf = RotatingBloom(m_bits, k, k_f, key=key, hash_kind=hash_kind)
        src, dst, sp, dp = wl.flow_fields()
        self.bf.insert(wl.flow_epoch, H.ip_to_bpf(src), H.ip_to_bpf(dst),
                       H.port_to_bpf(sp), H.port_to_bpf(dp))
        self.eps = self.bf.eps_true

    def meta(self) -> dict:
        n = self.bf.n_per_filter
        return {"eps_actual": self.eps, "eps_bloom": self.bf.eps_from_fill,
                "eps_floor": self.bf.eps_floor, "hash": self.bf.hash_kind,
                "eps_formula": self.bf.eps_formula(),
                "n_per_filter_mean": float(np.mean(n)), "n_per_filter_min": int(min(n)),
                "n_per_filter_max": int(max(n)), "fill_mean": float(np.mean(self.bf.fills))}

    # ---------------------------------------------------------------- hybrid simulation

    def analytic(self, c: np.ndarray, rng: np.random.Generator) -> np.ndarray:
        c = np.asarray(c, dtype=np.int64)
        if self.kind == "keyed_c1":
            return rng.binomial(self.S, self.eps, size=c.shape)
        return c + rng.binomial(self.S - c, self.eps)

    # ---------------------------------------------------------------- real hash scan

    def scan(self, src_host, dst_host, dport_host, chunk: int | None = None) -> np.ndarray:
        """Number of source ports p in [lo, hi] for which (src, dst, p, dport) matches any
        live filter, computed with the attacker's index function."""
        src_host, dst_host, dport_host = (np.atleast_1d(np.asarray(a)) for a in
                                          (src_host, dst_host, dport_host))
        sports_bpf = H.port_to_bpf(np.arange(self.lo, self.hi + 1))
        if self.bf.hash_kind == "wide":
            return self._scan_wide(src_host, dst_host, dport_host, sports_bpf, chunk or 64)
        if self.attacker_key is None:
            return self._scan_unkeyed(src_host, dst_host, dport_host, sports_bpf, chunk or 128)
        return self._scan_keyed(src_host, dst_host, dport_host, sports_bpf, chunk or 4)

    def _scan_unkeyed(self, src_host, dst_host, dport_host, sports_bpf, chunk):
        udp, dp_idx = np.unique(dport_host, return_inverse=True)
        PT = np.stack([H.port_term(sports_bpf, H.port_to_bpf(p)) for p in udp])   # (P, S)
        base = H.base_term(H.ip_to_bpf(src_host), H.ip_to_bpf(dst_host))         # (N,)
        mask = H.U32(self.bf.m_bits - 1)
        out = np.empty(len(base), dtype=np.int64)
        for a in range(0, len(base), chunk):
            parts = base[a:a + chunk, None] ^ PT[dp_idx[a:a + chunk]]           # (B, S)
            acc = [np.ones(parts.shape, dtype=bool) for _ in self.bf.filters]
            for s in H.seeds(self.bf.k):
                pos = H.mix32(parts ^ s) & mask
                for f, ac in zip(self.bf.filters, acc):
                    ac &= f.test(pos)
            hit = acc[0]
            for ac in acc[1:]:
                hit |= ac
            out[a:a + chunk] = hit.sum(axis=1)
        return out

    def _scan_wide(self, src_host, dst_host, dport_host, sports_bpf, chunk):
        out = np.empty(len(src_host), dtype=np.int64)
        for a in range(0, len(src_host), chunk):
            base = H.wide_base(H.ip_to_bpf(src_host[a:a + chunk]), H.ip_to_bpf(dst_host[a:a + chunk]))
            tail = H.wide_tail(sports_bpf[None, :], H.port_to_bpf(dport_host[a:a + chunk])[:, None])
            pos = H.wide_positions_from_parts(base[:, None], tail, self.bf.m_bits, self.bf.k)
            out[a:a + chunk] = self.bf.contains_positions(pos).sum(axis=1)
        return out

    def _scan_keyed(self, src_host, dst_host, dport_host, sports_bpf, chunk):
        out = np.empty(len(src_host), dtype=np.int64)
        for a in range(0, len(src_host), chunk):
            s = H.ip_to_bpf(src_host[a:a + chunk])[:, None]
            d = H.ip_to_bpf(dst_host[a:a + chunk])[:, None]
            dp = H.port_to_bpf(dport_host[a:a + chunk])[:, None]
            pos = H.keyed_positions(self.attacker_key, s, d, sports_bpf[None, :], dp,
                                    self.bf.m_bits, self.bf.k)                    # (k, B, S)
            out[a:a + chunk] = self.bf.contains_positions(pos).sum(axis=1)
        return out

    def own_membership_count(self, src_host, dst_host, dport_host) -> np.ndarray:
        """Match counts using the FILTER's own index function (real key). For the C2 exact
        test: must equal scan() when the attacker holds the leaked key."""
        saved, self.attacker_key = self.attacker_key, self.filter_key
        try:
            return self.scan(src_host, dst_host, dport_host)
        finally:
            self.attacker_key = saved


def build_state(kind: str, wl: Workload, m_bits: int, k: int, k_f: int,
                rng: np.random.Generator):
    if kind == "exact":
        return ExactState()
    if kind == "none":
        return NoneState()
    return BloomState(kind, wl, m_bits, k, k_f, rng)
