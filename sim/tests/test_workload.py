"""Common random numbers: one graph per rep, settings differ only in c (monotone coupling),
and source ports / times are prefix-consistent per edge."""
import numpy as np

from sim import workload
from sim.tests.conftest import WCFG

SETTINGS = [
    {"name": "a", "dist": "zipf_trunc", "s": 2.0, "max": 200},
    {"name": "b", "dist": "zipf_trunc", "s": 1.5, "max": 200},
    {"name": "c", "dist": "lognormal", "mu": 1.0, "sigma": 1.0},
]


def test_crn_same_graph_prefix_consistent():
    gr = workload.generate_graph(WCFG, np.random.default_rng(11))
    wls = [workload.assign_conns(gr, s, 2, 3600.0) for s in SETTINGS]
    for wl in wls:
        assert np.array_equal(wl.edge_host, gr.edge_host)
        assert np.array_equal(wl.edge_dest, gr.edge_dest)
        assert (wl.edge_c >= 1).all() and (wl.edge_c <= wl.S).all()
        for e in range(0, wl.n_edges, 7):            # distinct ports per edge
            p = wl.flow_sport[wl.flow_edge == e]
            assert len(np.unique(p)) == len(p)
            assert ((p >= wl.port_lo) & (p <= wl.port_hi)).all()
    a, b = wls[0], wls[1]
    assert (b.edge_c >= a.edge_c).all()              # zipf s=1.5 stochastically dominates s=2
    for e in np.flatnonzero(b.edge_c > a.edge_c)[:50]:
        ca = a.edge_c[e]
        assert np.array_equal(a.flow_sport[a.flow_edge == e], b.flow_sport[b.flow_edge == e][:ca])
        assert np.array_equal(a.flow_time[a.flow_edge == e], b.flow_time[b.flow_edge == e][:ca])


def test_same_seed_same_graph():
    g1 = workload.generate_graph(WCFG, np.random.default_rng(5))
    g2 = workload.generate_graph(WCFG, np.random.default_rng(5))
    assert np.array_equal(g1.edge_dest, g2.edge_dest) and np.array_equal(g1.edge_seed, g2.edge_seed)


def test_inverse_cdf_matches_distribution():
    u = np.random.default_rng(0).uniform(size=200_000)
    spec = {"dist": "zipf_trunc", "s": 2.0, "max": 50}
    x = workload.conns_inverse_cdf(spec, u)
    p = np.arange(1, 51, dtype=float) ** -2.0
    p /= p.sum()
    emp = np.bincount(x, minlength=51)[1:] / len(x)
    assert np.abs(emp - p).max() < 0.005
