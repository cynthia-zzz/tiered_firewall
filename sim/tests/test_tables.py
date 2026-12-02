import numpy as np

from sim import tables


def _row(conn, rep, state, eps, v):
    r = {"conn_setting": conn, "rep": str(rep), "state": state, "eps_actual": str(eps)}
    for k, _ in tables.METRICS:
        r[k] = str(v)
    return r


def test_log_interp_and_source_switch():
    rows = []
    for rep, off in ((0, 0.0), (1, 0.02)):
        # IW reaches down to 5e-5 (its floor); wide continues to 1e-6
        rows += [_row("a", rep, "rotating", e, v + off) for e, v in ((1e-1, 0.0), (1e-3, 0.2), (5e-5, 0.6))]
        rows += [_row("a", rep, "rotating_wide", e, v + off) for e, v in ((1e-1, 0.0), (1e-3, 0.2), (1e-6, 0.9))]
    t = {r["eps"]: r for r in tables.headline(rows)}
    assert t[1e-2]["source"] == "IW hash"
    assert np.isclose(t[1e-2]["delta_auc_mean"], 0.1 + 0.01)        # halfway in log10 eps
    assert np.isclose(t[1e-2]["delta_auc_sd"], np.std([0.1, 0.12], ddof=1))
    assert t[1e-4]["source"] == "IW hash"                           # 1e-4 >= IW min 5e-5
    assert t[1e-5]["source"] == "64-bit hash (sim-only)"            # below IW floor
    assert np.isclose(t[1e-5]["delta_auc_mean"], 0.2 + 0.7 * 2 / 3 + 0.01)
    assert t[1e-5]["n_reps"] == 2


def test_memory_crossing_and_iw_status():
    # leakage rises as eps falls; crossing at 0.25 lies halfway (in log eps) between 1e-3 and 1e-4
    pts = [(1e-2, 0.0), (1e-3, 0.1), (1e-4, 0.4), (1e-5, 0.9)]
    e, st = tables._crossing(pts, 0.25)
    assert st == "ok" and np.isclose(np.log10(e), -3.5)
    assert tables._crossing(pts, 0.95)[1] == "not_reached"
    assert tables._crossing([(1e-2, 0.3), (1e-3, 0.5)], 0.25)[1] == "above_grid"

    def r(state, rep, eps, m, norm, floor):
        return {"conn_setting": "a", "rep": str(rep), "state": state, "eps_actual": str(eps),
                "m_bits": str(m), "n_flows": "1000", "k_f": "2", "delta_auc_norm": str(norm),
                "eps_floor": str(floor)}
    rows = []
    for rep in (0, 1):
        rows += [r("rotating_wide", rep, e, m, v, 0) for e, m, v in ((1e-2, 2**13, 0.0), (1e-3, 2**15, 0.1),
                                                                    (1e-4, 2**17, 0.4), (1e-5, 2**19, 0.9))]
        rows += [r("rotating", rep, e, m, v, 5e-5) for e, m, v in ((1e-2, 2**13, 0.0), (1e-3, 2**15, 0.1),
                                                                   (6e-5, 2**19, 0.5))]
    t = {x["target_norm_dauc"]: x for x in tables.memory(rows)}
    assert t[0.25]["iw_status"] == "ok" and t[0.25]["n_reps"] == 2
    assert np.isclose(t[0.25]["bits_per_flow_wide_mean"], 2 * 2**16 / 1000)   # halfway in log
    assert t[0.5]["iw_status"] == "ok"                    # crossing 6.3e-5 >= IW grid min 6e-5
    old = tables.MEM_TARGETS
    try:
        tables.MEM_TARGETS = (0.53, 0.6)                  # crossings ~5.5e-5 and 4e-5
        t = {x["target_norm_dauc"]: x for x in tables.memory(rows)}
    finally:
        tables.MEM_TARGETS = old
    assert t[0.53]["iw_status"] == "beyond_grid"          # above floor 5e-5, below IW grid
    assert t[0.6]["iw_status"] == "unreachable"           # below the IW floor
