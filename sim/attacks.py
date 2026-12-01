"""Attacks.

Z1 membership scan (E2): candidates = all Z1 hosts x top-K destinations (by true popularity).
For each candidate (u, v) the attacker counts matching source ports x over all S ports.
  prior score    log prior odds of (u, v) from destination popularity (Z1 only)
  state score    log LR of x under the minimal alternative c = 1:
                   P(x | edge)     = Binom(x - 1; S - 1, eps)
                   P(x | non-edge) = Binom(x;     S,     eps)
                   => LR = x / (S * eps);  x = 0 -> LR = 0 -> score -inf
                 (an edge in W always matches, so zero matches rules it out).
                 eps = 0 (exact log): x > 0 -> +inf.
  combined       prior + state.
Hybrid simulation: a stratified subsample (about half true edges, half non-edges) is scanned
with real hashes; the remaining candidates get analytic draws (states.BloomState.analytic).

Z2 targeted test (E3): see e3.py.
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from sim.workload import Workload


@dataclass
class Candidates:
    host: np.ndarray      # (N,) host index
    dest: np.ndarray      # (N,) dest index (== popularity rank)
    label: np.ndarray     # (N,) bool, true edge in G_W
    c: np.ndarray         # (N,) connections in W (0 for non-edges)
    src_ip: np.ndarray
    dst_ip: np.ndarray
    dport: np.ndarray

    def __len__(self) -> int:
        return len(self.host)


def z1_candidates(wl: Workload, top_k: int) -> Candidates:
    D = len(wl.dest_ip)
    K = min(int(top_k), D)
    host = np.repeat(np.arange(wl.n_hosts), K)
    dest = np.tile(np.arange(K), wl.n_hosts)
    ekey = wl.edge_host * D + wl.edge_dest
    order = np.argsort(ekey)
    ekey_sorted, c_sorted = ekey[order], wl.edge_c[order]
    ckey = host * D + dest
    i = np.searchsorted(ekey_sorted, ckey)
    i_clip = np.minimum(i, len(ekey_sorted) - 1)
    label = ekey_sorted[i_clip] == ckey
    c = np.where(label, c_sorted[i_clip], 0)
    return Candidates(host, dest, label, c, wl.host_ip[host], wl.dest_ip[dest], wl.dest_port[dest])


def stratified_scan_index(label: np.ndarray, n_scan: int, rng: np.random.Generator) -> np.ndarray:
    pos, neg = np.flatnonzero(label), np.flatnonzero(~label)
    n_pos = min(n_scan // 2, len(pos))
    n_neg = min(n_scan - n_pos, len(neg))
    return np.concatenate([rng.choice(pos, n_pos, replace=False),
                           rng.choice(neg, n_neg, replace=False)])


def z1_counts(state, cand: Candidates, n_scan: int, rng: np.random.Generator):
    """Match counts x for every candidate, as the attacker observes them.

    Returns (x, scan_idx, x_analytic_at_scan). For Bloom states, x is analytic everywhere
    except at scan_idx, where it is the real hash-scan count; x_analytic_at_scan holds the
    analytic draw those candidates would otherwise have had (for the validation figure).
    Exact state: x = c. None state: x is None.
    """
    if state.kind == "exact":
        return cand.c.copy(), np.array([], dtype=np.int64), None
    if state.kind == "none":
        return None, np.array([], dtype=np.int64), None
    x = state.analytic(cand.c, rng)
    idx = stratified_scan_index(cand.label, n_scan, rng)
    x_analytic = x[idx].copy()
    x[idx] = state.scan(cand.src_ip[idx], cand.dst_ip[idx], cand.dport[idx])
    return x, idx, x_analytic


def state_llr(x: np.ndarray | None, eps: float, S: int, n: int) -> np.ndarray:
    """log LR of match count under the c = 1 alternative (see module docstring)."""
    if x is None:                                   # nothing stored: no evidence
        return np.zeros(n)
    x = np.asarray(x, dtype=float)
    out = np.full(x.shape, -np.inf)
    pos = x > 0
    if eps <= 0:
        out[pos] = np.inf
    else:
        out[pos] = np.log(x[pos]) - np.log(S * eps)
    return out


def prior_logodds(prior: np.ndarray, dest: np.ndarray) -> np.ndarray:
    p = prior[dest]
    return np.log(p) - np.log1p(-p)


def combine(prior_score: np.ndarray, state_score: np.ndarray) -> np.ndarray:
    # Finite prior + (+-inf) state stays +-inf; there is no inf - inf case.
    return prior_score + state_score
