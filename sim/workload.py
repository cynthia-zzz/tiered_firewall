"""Synthetic communication workload over one window W = k_f * epoch_s.

Model (all parameters come from the config; values marked TODO-cite there are placeholders):
  * n_hosts internal hosts, n_dests external destinations.
  * Destination popularity w_v ~ Zipf(s) over rank; destination index == popularity rank
    (index 0 is the most popular). Each destination has ONE service port (dest_ports mix).
  * Host u contacts d_u distinct destinations (d_u from host_degree), drawn without
    replacement with probability proportional to w_v. Each (u, v) is an edge of G_W.
  * Edge (u, v) carries c connections (conns_per_edge), capped at S so source ports can be
    drawn WITHOUT replacement from the ephemeral range: every connection is a distinct flow.
  * Each connection has a uniform start time in [0, W); epoch = floor(t / epoch_s).

Common random numbers (CRN): the graph (hosts, degrees, destinations, service ports) is drawn
ONCE per rep by `generate_graph`; `assign_conns` then draws connections per edge for each
conns_per_edge setting on that same graph. Per edge, c = F^{-1}_setting(u_e) with one shared
uniform u_e (monotone coupling across settings), and source ports / start times come from a
per-edge random stream, so a larger c extends the same port and time sequence (prefix-
consistent). Light/mid/heavy therefore differ only in c.

Z1 prior: the attacker's prior P(edge (u, v)) uses the TRUE popularity w (optimistic for the
attacker, hence conservative for privacy) averaged over the degree distribution.
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np
from scipy.special import ndtri

from sim.hashing import ip_str_to_host

INTERNAL_BASE = ip_str_to_host("128.112.0.0")   # hosts numbered inside a /16 (sim only)


@dataclass
class Workload:
    host_ip: np.ndarray       # (H,) host-order u32
    dest_ip: np.ndarray       # (D,) host-order u32
    dest_port: np.ndarray     # (D,) host-order service port
    popularity: np.ndarray    # (D,) Zipf probabilities, sum 1, non-increasing in index
    edge_host: np.ndarray     # (E,) host index
    edge_dest: np.ndarray     # (E,) dest index
    edge_c: np.ndarray        # (E,) connections per edge, 1 <= c <= S
    flow_edge: np.ndarray     # (F,) edge index of each connection
    flow_sport: np.ndarray    # (F,) host-order source port
    flow_time: np.ndarray     # (F,) start time in [0, W)
    flow_epoch: np.ndarray    # (F,) floor(time / epoch_s)
    port_lo: int
    port_hi: int              # inclusive

    @property
    def S(self) -> int:
        return self.port_hi - self.port_lo + 1

    @property
    def n_hosts(self) -> int:
        return len(self.host_ip)

    @property
    def n_edges(self) -> int:
        return len(self.edge_host)

    def flow_fields(self):
        """Host-order (src_ip, dst_ip, sport, dport) arrays for every flow."""
        h = self.edge_host[self.flow_edge]
        d = self.edge_dest[self.flow_edge]
        return self.host_ip[h], self.dest_ip[d], self.flow_sport, self.dest_port[d]


def sample_dist(spec: dict, size: int, rng: np.random.Generator) -> np.ndarray:
    """Positive integer samples (>= 1) from a config distribution spec."""
    kind = spec["dist"]
    if kind == "fixed":
        x = np.full(size, int(spec["value"]))
    elif kind == "lognormal":
        x = np.ceil(rng.lognormal(spec["mu"], spec["sigma"], size))
    elif kind == "zipf_trunc":
        support = np.arange(1, int(spec["max"]) + 1)
        p = support.astype(float) ** -float(spec["s"])
        x = rng.choice(support, size=size, p=p / p.sum())
    else:
        raise ValueError(f"unknown dist {kind!r}")
    x = np.maximum(x, 1)
    if "max" in spec:
        x = np.minimum(x, int(spec["max"]))
    return x.astype(np.int64)


def zipf_popularity(n: int, s: float) -> np.ndarray:
    w = np.arange(1, n + 1, dtype=float) ** -s
    return w / w.sum()


def _random_external_ips(n: int, rng: np.random.Generator) -> np.ndarray:
    """Distinct unicast-looking addresses outside 10/8 and the simulated internal /16."""
    out: set[int] = set()
    while len(out) < n:
        cand = rng.integers(0x01000000, 0xDF000000, size=2 * (n - len(out)), dtype=np.int64)
        cand = cand[((cand >> 24) != 10) & ((cand >> 16) != (INTERNAL_BASE >> 16))]
        out.update(int(c) for c in cand)
    return np.array(sorted(out)[:n], dtype=np.uint32)[rng.permutation(n)]


@dataclass
class Graph:
    """Per-rep draw shared by all conns_per_edge settings (common random numbers)."""
    host_ip: np.ndarray
    dest_ip: np.ndarray
    dest_port: np.ndarray
    popularity: np.ndarray
    edge_host: np.ndarray
    edge_dest: np.ndarray
    edge_u: np.ndarray        # (E,) uniform in (0, 1): drives c via inverse CDF
    edge_seed: np.ndarray     # (E,) per-edge stream seed for source ports / start times
    port_lo: int
    port_hi: int


def generate_graph(wcfg: dict, rng: np.random.Generator) -> Graph:
    H, D = int(wcfg["n_hosts"]), int(wcfg["n_dests"])
    host_ip = (INTERNAL_BASE + 1 + np.arange(H)).astype(np.uint32)
    dest_ip = _random_external_ips(D, rng)
    ports = np.array(list(wcfg["dest_ports"].keys()), dtype=np.int64)
    pmix = np.array(list(wcfg["dest_ports"].values()), dtype=float)
    dest_port = rng.choice(ports, size=D, p=pmix / pmix.sum())
    pop = zipf_popularity(D, float(wcfg["dest_zipf_s"]))
    degree = np.minimum(sample_dist(wcfg["host_degree"], H, rng), D)
    eh, ed = [], []
    for u in range(H):
        dests = rng.choice(D, size=int(degree[u]), replace=False, p=pop)
        eh.append(np.full(len(dests), u))
        ed.append(dests)
    edge_host = np.concatenate(eh).astype(np.int64)
    edge_dest = np.concatenate(ed).astype(np.int64)
    E = len(edge_host)
    edge_u = rng.uniform(np.nextafter(0.0, 1.0), 1.0, size=E)
    edge_seed = rng.integers(0, 2**63, size=E, dtype=np.int64)
    return Graph(host_ip, dest_ip, dest_port, pop, edge_host, edge_dest, edge_u, edge_seed,
                 int(wcfg["src_ports"]["lo"]), int(wcfg["src_ports"]["hi"]))


def conns_inverse_cdf(spec: dict, u: np.ndarray) -> np.ndarray:
    """c = F^{-1}(u) for a conns_per_edge spec (integers >= 1, capped at spec max)."""
    kind = spec["dist"]
    if kind == "fixed":
        x = np.full(len(u), int(spec["value"]))
    elif kind == "zipf_trunc":
        support = np.arange(1, int(spec["max"]) + 1)
        p = support.astype(float) ** -float(spec["s"])
        cdf = np.cumsum(p / p.sum())
        x = support[np.minimum(np.searchsorted(cdf, u, side="left"), len(support) - 1)]
    elif kind == "lognormal":
        x = np.ceil(np.exp(spec["mu"] + spec["sigma"] * ndtri(u)))
    else:
        raise ValueError(f"unknown dist {kind!r}")
    x = np.maximum(x, 1)
    if "max" in spec:
        x = np.minimum(x, int(spec["max"]))
    return x.astype(np.int64)


def _distinct_prefix(g: np.random.Generator, c: int, S: int) -> np.ndarray:
    """First c distinct values of the stream g.integers(0, S): prefix-consistent in c."""
    seen: dict[int, None] = {}
    while len(seen) < c:
        for v in g.integers(0, S, size=max(16, 2 * (c - len(seen)))).tolist():
            seen.setdefault(v, None)
            if len(seen) == c:
                break
    return np.fromiter(seen.keys(), dtype=np.int64, count=c)


def assign_conns(gr: Graph, conns_spec: dict, k_f: int, epoch_s: float) -> "Workload":
    S = gr.port_hi - gr.port_lo + 1
    W = k_f * epoch_s
    edge_c = np.minimum(conns_inverse_cdf(conns_spec, gr.edge_u), S)
    flow_edge = np.repeat(np.arange(len(edge_c)), edge_c)
    flow_sport = np.empty(len(flow_edge), dtype=np.int64)
    flow_time = np.empty(len(flow_edge), dtype=float)
    start = 0
    for e, c in enumerate(edge_c.tolist()):
        seed = int(gr.edge_seed[e])
        flow_sport[start:start + c] = gr.port_lo + _distinct_prefix(np.random.default_rng([seed, 0]), c, S)
        flow_time[start:start + c] = np.random.default_rng([seed, 1]).uniform(0.0, W, size=c)
        start += c
    flow_epoch = np.minimum((flow_time // epoch_s).astype(np.int64), k_f - 1)
    return Workload(gr.host_ip, gr.dest_ip, gr.dest_port, gr.popularity, gr.edge_host,
                    gr.edge_dest, edge_c, flow_edge, flow_sport, flow_time, flow_epoch,
                    gr.port_lo, gr.port_hi)


def generate(wcfg: dict, k_f: int, epoch_s: float, rng: np.random.Generator,
             conns_spec: dict) -> "Workload":
    """Graph + connections in one call (tests / single-setting use)."""
    return assign_conns(generate_graph(wcfg, rng), conns_spec, k_f, epoch_s)


def z1_prior(popularity: np.ndarray, degree_spec: dict, n_dests: int,
             rng: np.random.Generator, n_mc: int = 4000) -> np.ndarray:
    """P(host u contacts v) under Z1, using the true popularity w (optimistic for the
    attacker). Approximation: E_d[1 - (1 - w_v)^d] with d drawn from the degree distribution
    (with-replacement approximation of the without-replacement draw). Monotone in w_v."""
    d = np.minimum(sample_dist(degree_spec, n_mc, rng), n_dests)
    vals, counts = np.unique(d, return_counts=True)
    q = np.zeros_like(popularity)
    for v, c in zip(vals, counts):
        q += c * (1.0 - popularity) ** float(v)
    p = 1.0 - q / n_mc
    return np.clip(p, 1e-12, 1 - 1e-12)
