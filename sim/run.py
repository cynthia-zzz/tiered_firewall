"""Run an experiment from a config and write a new, never-overwritten run directory:

    experiments/<exp_id>/<YYYYmmdd-HHMMSS>_<desc>/
        config.yaml          frozen copy of the config actually used
        meta.json            git commit, dirty flag, package versions, timings, command
        m_grid.json          (E2) m values chosen per conns setting, with predicted eps
        results.csv          one row per (conn setting, rep, state, m_bits)
        scan_validation.npz  hybrid-sim check: real scan vs analytic counts (Bloom states)

Usage (repo root):  python -m sim.run sim/configs/e2_smoke.yaml [--jobs 4]
"""
from __future__ import annotations

import argparse
import copy
import csv
import datetime as dt
import json
import os
import platform
import subprocess
import sys
import time

import numpy as np
import yaml

from sim import attacks, config, metrics, workload
from sim.states import build_state

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def git_info() -> dict:
    def g(*args):
        return subprocess.run(["git", *args], cwd=REPO, capture_output=True, text=True).stdout.strip()
    return {"commit": g("rev-parse", "HEAD"), "dirty": bool(g("status", "--porcelain"))}


def public_path(arg: str) -> str:
    """Make a command-line argument safe to commit: paths inside the repo become repo-relative
    (forward slashes); absolute or outside-repo paths become "<outside repo>" so no local
    username or folder layout is recorded. Non-path arguments pass through unchanged."""
    looks_like_path = os.path.isabs(arg) or os.sep in arg or "/" in arg or os.path.exists(arg)
    if not looks_like_path or arg.startswith("-"):
        return arg
    full = os.path.abspath(arg)
    try:
        rel = os.path.relpath(full, REPO)
    except ValueError:                      # different drive on Windows
        return "<outside repo>"
    if rel == ".." or rel.startswith(".." + os.sep):
        return "<outside repo>"
    return rel.replace(os.sep, "/")


def versions() -> dict:
    import matplotlib, scipy  # noqa: E401
    return {"python": sys.version.split()[0], "numpy": np.__version__, "scipy": scipy.__version__,
            "matplotlib": matplotlib.__version__, "yaml": yaml.__version__,
            "platform": platform.platform()}


def make_run_dir(base: str, cfg: dict) -> str:
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    d = os.path.join(base, cfg["exp_id"], f"{stamp}_{cfg['desc']}")
    os.makedirs(d, exist_ok=False)          # never overwrite an existing run
    return d


def rng_for(*parts: int) -> np.random.Generator:
    return np.random.default_rng(np.random.SeedSequence([int(p) for p in parts]))


def write_csv(path: str, rows: list[dict]) -> None:
    keys: list[str] = []
    for r in rows:
        keys += [k for k in r if k not in keys]
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)


def run_pool(fn, arglist: list, jobs: int) -> list:
    if jobs > 1:
        import multiprocessing as mp
        with mp.get_context("spawn").Pool(jobs) as pool:
            return pool.map(fn, arglist, chunksize=1)
    return [fn(a) for a in arglist]


# ---------------------------------------------------------------------------------- E2
#
# m grid: the sim indexes bits with h & (m - 1) exactly like the eBPF program, so m stays a
# power of two. Every power of two in [2^min_log2, 2^max_log2] whose PREDICTED union eps
# (textbook formula, rep-0 flow counts) falls in eps_band is used (eps changes by up to ~8x
# per doubling of m). Results are plotted against eps_actual measured on each snapshot.
# Keyed states (sanity checks only) use, per target eps, the power of two closest in log eps.
#
# Common random numbers: each rep's graph is drawn once (generate_graph with rng_for(seed, 0))
# and every conns setting assigns connections on that same graph.

STATE_IDS = {"exact": 0, "rotating": 1, "keyed_c1": 2, "keyed_c2": 3, "none": 4, "rotating_wide": 5}


def choose_m_grid(cfg: dict) -> dict:
    """{conn_name: {"main": [...], "wide": [...], "keyed": [...], ...}} from rep 0.

    main (IW hash): every 2^j with predicted eps (incl. the 32-bit floor q = n/2^32) in the
      band, stopping once the Bloom term drops below 10% of q (smaller steps no longer move
      eps; the last point sits ~1.1 q).
    wide / keyed: every 2^j with predicted Bloom eps in the band (no floor)."""
    from sim.bloom import predicted_bloom_eps, predicted_union_eps
    wcfg, fw = cfg["workload"], cfg["firewall"]
    k, k_f, epoch_s = int(fw["k"]), int(fw["k_f"]), float(fw["epoch_s"])
    g = fw["m_grid"]
    cands = [2 ** e for e in range(int(g["min_log2"]), int(g["max_log2"]) + 1)]
    lo, hi = map(float, g["eps_band"])
    gr = workload.generate_graph(wcfg, rng_for(int(cfg["seed"]), 0))
    out = {}
    for conns in wcfg["conns_per_edge"]:
        wl = workload.assign_conns(gr, conns, k_f, epoch_s)
        n = np.bincount(wl.flow_epoch % k_f, minlength=k_f)
        q = float(n.sum()) / 2.0 ** 32
        pred_iw = {m: predicted_union_eps(n, m, k, "iw") for m in cands}
        pred_b = {m: predicted_bloom_eps(n, m, k) for m in cands}
        main = [m for m in cands if lo <= pred_iw[m] <= hi and pred_b[m] >= 0.1 * q]
        if main and main[-1] != cands[-1]:            # one point at the floor
            nxt = cands[cands.index(main[-1]) + 1]
            if pred_iw[nxt] >= lo:
                main.append(nxt)
        wide = [m for m in cands if lo <= pred_b[m] <= hi]
        keyed = sorted({min(cands, key=lambda m: abs(np.log(max(pred_b[m], 1e-300)) - np.log(float(t))))
                        for t in fw.get("keyed", {}).get("eps_targets", [])})
        out[conns["name"]] = {"main": main, "wide": wide, "keyed": keyed,
                              "n_per_filter_rep0": n.tolist(), "iw_floor_rep0": q,
                              "pred_eps_iw": {str(m): pred_iw[m] for m in main},
                              "pred_eps_bloom": {str(m): pred_b[m] for m in sorted(set(wide) | set(keyed))}}
    return out


def plan_units(cfg: dict, grid: dict) -> list[dict]:
    fw = cfg["firewall"]
    states = fw["states"]
    keyed_reps = int(fw.get("keyed", {}).get("n_reps", cfg["n_reps"]))
    units = []
    for rep in range(int(cfg["n_reps"])):
        for ci, conns in enumerate(cfg["workload"]["conns_per_edge"]):
            main = [s for s in states if s in ("exact", "rotating", "none")]
            if main:
                units.append({"rep": rep, "ci": ci, "states": main, "m": grid[conns["name"]]["main"]})
            if "rotating_wide" in states:
                units.append({"rep": rep, "ci": ci, "states": ["rotating_wide"],
                              "m": grid[conns["name"]]["wide"]})
            if rep < keyed_reps:
                for s in states:
                    if s.startswith("keyed"):
                        units.append({"rep": rep, "ci": ci, "states": [s],
                                      "m": grid[conns["name"]]["keyed"]})
    return units


def run_unit(args):
    """One (rep, conns setting, state group). Regenerates the rep's graph deterministically
    (common random numbers), so units are independent and can run in parallel."""
    cfg, unit = args
    wcfg, fw, att = cfg["workload"], cfg["firewall"], cfg["attack"]
    k, k_f, epoch_s = int(fw["k"]), int(fw["k_f"]), float(fw["epoch_s"])
    top_k, n_scan = int(att["top_k_dests"]), int(att["scan_subsample"])
    n_scan_keyed = int(att.get("scan_subsample_keyed", n_scan))
    fpr, top = float(att.get("fpr", 0.01)), int(att.get("top_n", 100))
    rep, ci = unit["rep"], unit["ci"]
    conns = wcfg["conns_per_edge"][ci]
    seed = int(cfg["seed"]) + rep

    gr = workload.generate_graph(wcfg, rng_for(seed, 0))
    wl = workload.assign_conns(gr, conns, k_f, epoch_s)
    prior = workload.z1_prior(wl.popularity, wcfg["host_degree"], len(wl.dest_ip), rng_for(seed, 1))
    cand = attacks.z1_candidates(wl, top_k)
    prior_s = attacks.prior_logodds(prior, cand.dest)
    common = {"exp_id": cfg["exp_id"], "desc": cfg["desc"], "conn_setting": conns["name"],
              "rep": rep, "seed": seed, "k": k, "k_f": k_f, "epoch_s": epoch_s, "S": wl.S,
              "n_hosts": wl.n_hosts, "n_dests": len(wl.dest_ip), "top_k": top_k,
              "n_true_edges": wl.n_edges, "n_flows": len(wl.flow_edge), "n_cand": len(cand)}
    vtag = ""
    if unit.get("variant"):
        common = {"variant": unit["variant"], "dest_zipf_s": float(wcfg["dest_zipf_s"]), **common}
        vtag = f"{unit['variant']}__"
    rows, val = [], {}
    for state_kind in unit["states"]:
        sid = STATE_IDS[state_kind]
        for m_bits in (unit["m"] if state_kind not in ("exact", "none") else [None]):
            t0 = time.time()
            mm = m_bits or 0
            st = build_state(state_kind, wl, m_bits or 64, k, k_f, rng_for(seed, ci, 2, sid, mm))
            ns = n_scan_keyed if state_kind.startswith("keyed") else n_scan
            x, scan_idx, x_an = attacks.z1_counts(st, cand, ns, rng_for(seed, ci, 3, sid, mm))
            state_s = attacks.state_llr(x, st.eps, wl.S, len(cand))
            naive_c1 = ""
            if state_kind == "keyed_c1":
                # Rational C1 attacker: it knows the filter is keyed and that it lacks the key,
                # so the filter carries no usable evidence -> combined = prior (dAUC = 0).
                # Diagnostic only: a naive attacker applying the c = 1 LR to wrong-key counts.
                comb_s = prior_s
                naive_c1 = (metrics.auc(attacks.combine(prior_s, state_s), cand.label)
                            - metrics.auc(prior_s, cand.label))
            else:
                comb_s = attacks.combine(prior_s, state_s)
            met = metrics.edge_metrics(prior_s, state_s, comb_s, cand.label, wl.n_edges,
                                       rng_for(seed, ci, 4, sid, mm), fpr=fpr, top=top)
            meta = st.meta()
            row = {**common, "state": state_kind, "m_bits": m_bits if m_bits else "",
                   **meta, **met, "delta_auc_naive_c1": naive_c1,
                   "n_scanned_pos": int(cand.label[scan_idx].sum()),
                   "n_scanned_neg": int((~cand.label[scan_idx]).sum()),
                   "runtime_s": round(time.time() - t0, 3)}
            rows.append(row)
            if len(scan_idx):
                tag = f"{vtag}{conns['name']}__r{rep}__{state_kind}__m{m_bits}"
                val[f"{tag}__x_scan"] = x[scan_idx]
                val[f"{tag}__x_analytic"] = x_an
                val[f"{tag}__label"] = cand.label[scan_idx]
                val[f"{tag}__c"] = cand.c[scan_idx]
                val[f"{tag}__eps"] = np.array([st.eps])
            print(f"[E2] {conns['name']} rep={rep} {state_kind:9s} m={m_bits} "
                  f"eps={meta['eps_actual']:.3g} dAUC={met['delta_auc']:+.4f} "
                  f"({row['runtime_s']}s)", flush=True)
    return rows, val


def variant_cfgs(cfg: dict) -> list[tuple[str | None, dict]]:
    """Optional `variants: [{name, workload: {overrides}}]` (robustness runs). Each variant is
    the base config with its workload keys overridden; same seeds (common random numbers).
    Without `variants`, a single unnamed variant: behaviour identical to before."""
    vs = cfg.get("variants")
    if not vs:
        return [(None, cfg)]
    out = []
    for v in vs:
        c = copy.deepcopy(cfg)
        c["workload"].update(v.get("workload", {}))
        out.append((str(v["name"]), c))
    return out


def run_e2(cfg: dict, run_dir: str, jobs: int = 1) -> None:
    grids, args = {}, []
    for name, vc in variant_cfgs(cfg):
        grid = choose_m_grid(vc)
        grids[name or "base"] = grid
        for u in plan_units(vc, grid):
            u["variant"] = name
            args.append((vc, u))
    with open(os.path.join(run_dir, "m_grid.json"), "w") as f:
        json.dump(grids if cfg.get("variants") else grids["base"], f, indent=2)
    args.sort(key=lambda a: (not a[1]["states"][0].startswith("keyed"), -len(a[1]["m"])))  # slow first
    print(f"[E2] {len(args)} units, jobs={jobs}", flush=True)
    results = run_pool(run_unit, args, jobs)
    rows, val = [], {}
    for r, v in results:
        rows += r
        val.update(v)
    conn_order = {c["name"]: i for i, c in enumerate(cfg["workload"]["conns_per_edge"])}
    rows.sort(key=lambda r: (r.get("variant", ""), conn_order[r["conn_setting"]], r["rep"],
                             STATE_IDS[r["state"]], r["m_bits"] or 0))
    write_csv(os.path.join(run_dir, "results.csv"), rows)
    np.savez_compressed(os.path.join(run_dir, "scan_validation.npz"), **val)


# ---------------------------------------------------------------------------------- main

def main(argv=None) -> str:
    ap = argparse.ArgumentParser()
    ap.add_argument("config")
    ap.add_argument("--out", default=os.path.join(REPO, "experiments"))
    ap.add_argument("--jobs", type=int, default=1, help="parallel worker processes")
    args = ap.parse_args(argv)
    cfg = config.load(args.config)
    git = git_info()                        # BEFORE creating the run dir (its files would read as dirty)
    run_dir = make_run_dir(args.out, cfg)
    with open(os.path.join(run_dir, "config.yaml"), "w") as f:
        yaml.safe_dump(cfg, f, sort_keys=False)
    meta = {"config_source": public_path(args.config),
            "command": " ".join([os.path.basename(sys.executable), "-m", "sim.run",
                                 *(public_path(a) for a in sys.argv[1:])]),
            "git": git, "versions": versions(), "jobs": args.jobs,
            "start": dt.datetime.now().isoformat(timespec="seconds")}
    t0 = time.time()
    if cfg["exp_id"] == "E2":
        run_e2(cfg, run_dir, args.jobs)
    else:
        from sim import e3
        e3.run_e3(cfg, run_dir, args.jobs)
    meta["end"] = dt.datetime.now().isoformat(timespec="seconds")
    meta["runtime_s"] = round(time.time() - t0, 1)
    with open(os.path.join(run_dir, "meta.json"), "w") as f:
        json.dump(meta, f, indent=2)
    print(f"wrote {run_dir}")
    return run_dir


if __name__ == "__main__":
    main()
