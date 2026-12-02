"""E3: connections needed to detect one targeted edge (attacker Z2), per perimeter FPR eps.

Setup per target eps:
  * A rotating Bloom filter (k_f filters of m_bits each, IW hash) is filled with random
    background flows (random src/dst, source port in the ephemeral range, service port from
    the dest_ports mix, random epoch). The per-filter background count is chosen (bisection)
    so the predicted union eps -- including the IW hash's 32-bit floor n/2^32 -- equals the
    target; eps_actual = q + (1 - q) eps_bloom is measured on the snapshot exactly as in E2
    and is what the attacker uses. hash: "iw" (prototype, default) or "wide" (sim-only).
  * Z2 test for a target pair (u, v): x = number of matching source ports out of S.
    Null (no edge): x ~ Binomial(S, eps_actual). Reject (declare an edge) iff x > t, where t is
    the smallest integer with P_null(X > t) <= fpr. The null is discrete, so the achieved FPR
    P_null(X > t) is <= fpr and is reported; no randomized test.
  * Power(c) analytic: P(c + Binomial(S - c, eps) > t).
  * Power(c) by real hash scan: n_scan_trials fresh target pairs per c; each inserts its c
    flows (distinct source ports, random epochs) into a COPY of the background filter, then
    scans all S ports. Empirical FPR: the same with c = 0.
  * Overlay: c* = z * sqrt(S eps (1 - eps)) / (1 - eps) with z = Phi^{-1}(1 - fpr) (2.33 at 1%).
    The edge's own c ports always match, replacing c ports that would have matched at rate eps,
    so the mean shifts by c (1 - eps), hence the 1 / (1 - eps). (Before 2026-12-01 the saved
    c_star_z omitted it; plots recompute c* from eps_actual, S and z.) Roughly
    where power crosses 50%; the S6 table in THESIS_CONTEXT used z = 3.
"""
from __future__ import annotations

import copy
import os

import numpy as np
from scipy import stats

from sim import hashing as H
from sim.bloom import RotatingBloom, predicted_union_eps
from sim.states import BloomState


def background_n_for_eps(eps_union: float, m_bits: int, k: int, k_f: int,
                         hash_kind: str = "iw") -> int:
    """Per-filter background flow count whose predicted union eps (incl. floor) hits target."""
    lo, hi = 0, 1
    while predicted_union_eps([hi] * k_f, m_bits, k, hash_kind) < eps_union:
        hi *= 2
        if hi > 2**34:
            raise ValueError(f"eps {eps_union} unreachable with m = {m_bits}")
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if predicted_union_eps([mid] * k_f, m_bits, k, hash_kind) < eps_union:
            lo = mid
        else:
            hi = mid
    return hi


def null_threshold(S: int, eps: float, fpr: float) -> tuple[int, float]:
    """Smallest t with P(Binom(S, eps) > t) <= fpr, and that achieved FPR."""
    t = int(stats.binom.isf(fpr, S, eps))
    while stats.binom.sf(t, S, eps) > fpr:
        t += 1
    while t > 0 and stats.binom.sf(t - 1, S, eps) <= fpr:
        t -= 1
    return t, float(stats.binom.sf(t, S, eps))


def c_star(S: int, eps: float, z: float) -> float:
    """Connections at which the edge's mean count exceeds the null mean by z null sds."""
    return z * np.sqrt(S * eps * (1.0 - eps)) / (1.0 - eps)


def power_analytic(c: int, S: int, eps: float, t: int) -> float:
    # P(c + Y > t), Y ~ Binom(S - c, eps)  <=>  P(Y > t - c)
    return float(stats.binom.sf(t - c, S - c, eps)) if t - c >= 0 else 1.0


def _rand_ips(rng, n):
    return rng.integers(0x01000000, 0xDF000000, size=n, dtype=np.int64).astype(np.uint32)


def _dport_mix(e3cfg, rng, n):
    ports = np.array(list(e3cfg["dest_ports"].keys()))
    p = np.array(list(e3cfg["dest_ports"].values()), dtype=float)
    return rng.choice(ports, size=n, p=p / p.sum())


def run_eps(args):
    cfg, ei, eps_target = args
    fw, e3 = cfg["firewall"], cfg["e3"]
    k, k_f, m_bits = int(fw["k"]), int(fw["k_f"]), int(e3["m_bits"])
    lo, hi = int(e3["src_ports"]["lo"]), int(e3["src_ports"]["hi"])
    S = hi - lo + 1
    fpr = float(e3["fpr"])
    rng = np.random.default_rng(np.random.SeedSequence([int(cfg["seed"]), ei]))

    hash_kind = str(e3.get("hash", "iw"))
    n_bg = background_n_for_eps(eps_target, m_bits, k, k_f, hash_kind)
    rb = RotatingBloom(m_bits, k, k_f, hash_kind=hash_kind)
    N = n_bg * k_f
    rb.insert(rng.integers(0, k_f, N), H.ip_to_bpf(_rand_ips(rng, N)), H.ip_to_bpf(_rand_ips(rng, N)),
              H.port_to_bpf(rng.integers(lo, hi + 1, N)), H.port_to_bpf(_dport_mix(e3, rng, N)))
    eps = rb.eps_true
    t, achieved = null_threshold(S, eps, fpr)

    # scanner reusing the E2 scan code on this filter
    st = BloomState.__new__(BloomState)
    st.kind, st.S, st.lo, st.hi, st.attacker_key, st.filter_key = "rotating", S, lo, hi, None, None

    def scan_trial(c):
        src, dst = _rand_ips(rng, 1), _rand_ips(rng, 1)
        dport = _dport_mix(e3, rng, 1)
        bf = copy.deepcopy(rb) if c else rb
        if c:
            sports = lo + rng.choice(S, size=c, replace=False)
            bf.insert(rng.integers(0, k_f, c), H.ip_to_bpf(np.repeat(src, c)), H.ip_to_bpf(np.repeat(dst, c)),
                      H.port_to_bpf(sports), H.port_to_bpf(np.repeat(dport, c)))
        st.bf = bf
        return int(st.scan(src, dst, dport)[0])

    n_trials = int(e3["n_scan_trials"])
    x0 = np.array([scan_trial(0) for _ in range(n_trials)])
    z = float(stats.norm.isf(fpr))
    rows = []
    for c in [int(c) for c in e3["c_values"]]:
        xs = np.array([scan_trial(c) for _ in range(n_trials)])
        rows.append({
            "exp_id": cfg["exp_id"], "desc": cfg["desc"], "seed": int(cfg["seed"]),
            "eps_index": ei, "eps_target": eps_target, "eps_actual": eps,
            "eps_bloom": rb.eps_from_fill, "eps_floor": rb.eps_floor, "hash": hash_kind,
            "eps_predicted": predicted_union_eps([n_bg] * k_f, m_bits, k, hash_kind),
            "m_bits": m_bits, "k": k, "k_f": k_f, "S": S, "n_per_filter_bg": n_bg,
            "fpr_target": fpr, "threshold_t": t, "achieved_fpr": achieved,
            "empirical_fpr_scan": float((x0 > t).mean()), "c": c,
            "power_analytic": power_analytic(c, S, eps, t),
            "power_scan": float((xs > t).mean()), "n_scan_trials": n_trials,
            "min_x_minus_c_scan": int((xs - c).min()),
            "c_star_z": c_star(S, eps, z), "z": z,
            "c_star_z3": c_star(S, eps, 3.0),
        })
    print(f"[E3] eps_target={eps_target:g} eps={eps:.3g} t={t} achieved_fpr={achieved:.4f} "
          f"emp_fpr={rows[0]['empirical_fpr_scan']:.3f}", flush=True)
    return rows


def run_e3(cfg: dict, run_dir: str, jobs: int = 1) -> None:
    from sim.run import run_pool, write_csv
    targets = [float(e) for e in cfg["e3"]["eps_targets"]]
    results = run_pool(run_eps, [(cfg, i, e) for i, e in enumerate(targets)], jobs)
    write_csv(os.path.join(run_dir, "results.csv"), [r for rows in results for r in rows])
