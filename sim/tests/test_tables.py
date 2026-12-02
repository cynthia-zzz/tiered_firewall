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
