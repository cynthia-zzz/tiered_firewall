"""Figures from SAVED run outputs only (results.csv, scan_validation.npz); no hard-coded numbers.

Usage:  python -m sim.plot experiments/E2/<run_dir> [--out DIR]
Writes to <run_dir>/figures/ by default and refuses to overwrite an existing figures dir.
"""
from __future__ import annotations

import argparse
import csv
import os
from collections import defaultdict

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from scipy import stats  # noqa: E402

# Categorical slots in fixed order (validated: CVD/normal-vision pass; aqua < 3:1 contrast, so
# every series also has a distinct marker and a legend; results.csv is the table view).
STATE_STYLE = {
    "rotating": {"color": "#2a78d6", "marker": "o", "label": "Rotating Bloom (IW hash)"},
    "keyed_c2": {"color": "#eb6834", "marker": "s", "label": "Keyed, key leaked (C2)"},
    "keyed_c1": {"color": "#1baf7a", "marker": "^", "label": "Keyed, key not leaked (C1, ignores filter)"},
    "rotating_wide": {"color": "#eda100", "marker": "D", "label": "Rotating Bloom, sim-only 64-bit hash (no 32-bit floor)"},
}
INK, MUTED, GRID = "#1f1f1e", "#6b6a63", "#e4e3de"


def _style(ax):
    ax.grid(True, color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color(MUTED)
    ax.tick_params(colors=MUTED, labelcolor=INK)


def load_rows(run_dir):
    with open(os.path.join(run_dir, "results.csv")) as f:
        return list(csv.DictReader(f))


def fig_e2(rows, out, metric="delta_auc", ylabel="Edge AUC advantage over prior (ΔAUC)"):
    conns = list(dict.fromkeys(r["conn_setting"] for r in rows))
    fig, axes = plt.subplots(1, len(conns), figsize=(4.2 * len(conns), 3.8), sharey=True,
                             sharex=True, squeeze=False)
    for ax, conn in zip(axes[0], conns):
        R = [r for r in rows if r["conn_setting"] == conn]
        ref = defaultdict(list)
        for r in R:
            if r["state"] in ("exact", "none"):
                ref[r["state"]].append(float(r[metric]))
        for state, st in STATE_STYLE.items():
            by_m = defaultdict(lambda: ([], []))
            for r in R:
                if r["state"] == state:
                    by_m[r["m_bits"]][0].append(float(r["eps_actual"]))
                    by_m[r["m_bits"]][1].append(float(r[metric]))
            if not by_m:
                continue
            pts = sorted((np.mean(e), np.mean(y), np.std(y)) for e, y in by_m.values())
            e, y, sd = map(np.array, zip(*pts))
            n_per = max(len(v[1]) for v in by_m.values())
            sparse = state.startswith("keyed")          # reduced grid: markers only, no line
            ax.errorbar(e, y, yerr=sd if n_per > 1 else None,
                        color=st["color"], marker=st["marker"], markersize=7 if sparse else 6,
                        linewidth=0 if sparse else 2, elinewidth=1.5,
                        capsize=2, label=st["label"])
        for state, ls, lab in (("exact", "--", "Exact log (upper bound)"),
                               ("none", ":", "Nothing stored (prior only)")):
            if ref[state]:
                ax.axhline(np.mean(ref[state]), color=MUTED if state == "none" else INK,
                           linestyle=ls, linewidth=1.5, label=lab)
        floors = [float(r["eps_floor"]) for r in R if r["state"] == "rotating" and r.get("eps_floor")]
        if floors:
            # IW hash: eps cannot go below q = n / 2^32 (32-bit state); its curve ends here.
            q = float(np.mean(floors))
            ax.axvline(q, color=STATE_STYLE["rotating"]["color"], linestyle=(0, (2, 2)),
                       linewidth=1.2)
            ax.annotate(f"IW floor {q:.1e}".replace("e-0", "e-"), xy=(q, 0.04), xycoords=("data", "axes fraction"),
                        xytext=(4, 0), textcoords="offset points", fontsize=7.5, color=INK,
                        va="bottom", ha="left", rotation=90)
        ax.set_xscale("log")
        ax.set_title(f"conns per edge: {conn}", color=INK, fontsize=10)
        ax.set_xlabel("Perimeter FPR ε (union of live filters)", color=INK)
        _style(ax)
    axes[0][0].invert_xaxis()                 # shared x: invert once. Left = leaky, right = tight
    axes[0][0].set_ylabel(ylabel, color=INK)
    h, l = axes[0][0].get_legend_handles_labels()
    fig.legend(h, l, loc="lower center", ncol=3, frameon=False, fontsize=8.5,
               bbox_to_anchor=(0.5, -0.06))
    n_main = len({r["rep"] for r in rows if r["state"] == "rotating"})
    n_keyed = len({r["rep"] for r in rows if r["state"].startswith("keyed")})
    fig.text(0.01, 0.995,
             f"E2, attacker Z1; same graphs across panels (common random numbers). Mean ± sd over "
             f"{n_main} graph(s); keyed states: reduced grid, {n_keyed} graph(s).\n"
             "C1 attacker lacks the key and ignores the filter (combined = prior, ΔAUC = 0); "
             "IW filter omitted: within one window W it equals the rotating filter (see E6). "
             "IW floor label = mean n/2³² over graphs."
             + ("\nNormalized ΔAUC = ΔAUC / (1 − AUC_prior)." if metric == "delta_auc_norm" else ""),
             fontsize=8, color=MUTED, va="top")
    fig.tight_layout(rect=(0, 0.1, 1, 0.91))
    for ext in ("png", "pdf"):
        fig.savefig(os.path.join(out, f"fig_e2_{metric}.{ext}"), dpi=200, bbox_inches="tight")
    plt.close(fig)


def _ecdf(ax, x, **kw):
    x = np.sort(x)
    ax.step(x, np.arange(1, len(x) + 1) / len(x), where="post", **kw)


def fig_validation(run_dir, out, state="rotating", rep=0, max_m=4):
    z = np.load(os.path.join(run_dir, "scan_validation.npz"))
    tags = sorted({k.rsplit("__", 1)[0] for k in z.files
                   if f"__{state}__" in k and f"__r{rep}__" in k},
                  key=lambda t: (t.split("__")[0], int(t.split("__m")[-1])))
    order = list(dict.fromkeys(r["conn_setting"] for r in load_rows(run_dir)))   # config order
    conns = [c for c in order if any(t.startswith(c + "__") for t in tags)]
    ms_by_conn = {}
    for conn in conns:                      # m grids differ per setting: subsample each row
        ms = sorted({int(t.split("__m")[-1]) for t in tags if t.startswith(conn + "__")})
        if len(ms) > max_m:
            ms = [ms[i] for i in np.linspace(0, len(ms) - 1, max_m).round().astype(int)]
        ms_by_conn[conn] = ms
    ncol = max(len(v) for v in ms_by_conn.values())
    fig, axes = plt.subplots(len(conns), ncol, figsize=(3.2 * ncol, 2.7 * len(conns)),
                             squeeze=False)
    blue, orange = STATE_STYLE["rotating"]["color"], STATE_STYLE["keyed_c2"]["color"]
    for i, conn in enumerate(conns):
        for j in range(len(ms_by_conn[conn]), ncol):
            axes[i][j].set_visible(False)
        for j, m in enumerate(ms_by_conn[conn]):
            ax, t = axes[i][j], f"{conn}__r{rep}__{state}__m{m}"
            xs, xa, lab, c = (z[f"{t}__{s}"] for s in ("x_scan", "x_analytic", "label", "c"))
            eps = float(z[f"{t}__eps"][0])
            ps = []
            # C1 (wrong key): true edges' own ports are not where the attacker looks, so
            # compare raw x, not x - c.
            edge_shift = 0 if state == "keyed_c1" else c[lab]
            edge_name = "edge x" if state == "keyed_c1" else "edge x − c"
            for sel, shift, col, name in ((~lab, 0, blue, "non-edge x"),
                                          (lab, edge_shift, orange, edge_name)):
                a, b = xs[sel] - shift, xa[sel] - shift
                _ecdf(ax, a, color=col, linewidth=2, label=f"{name}: hash scan")
                _ecdf(ax, b, color=col, linewidth=1.2, linestyle="--", label=f"{name}: analytic")
                ps.append(stats.ks_2samp(a, b).pvalue)
            ax.set_title(f"{conn}, m = {m:,} bits, ε = {eps:.2g}", fontsize=8.5, color=INK)
            ax.xaxis.set_major_locator(matplotlib.ticker.MaxNLocator(4, integer=True))
            ax.text(0.98, 0.04, f"KS p: non-edge {ps[0]:.2f}, edge {ps[1]:.2f}",
                    transform=ax.transAxes, ha="right", fontsize=7.5, color=MUTED)
            _style(ax)
            if j == 0:
                ax.set_ylabel("ECDF", color=INK)
            if i == len(conns) - 1:
                ax.set_xlabel("matching source ports (of S)", color=INK)
    h, l = axes[0][0].get_legend_handles_labels()
    fig.legend(h, l, loc="lower center", ncol=4, frameon=False, fontsize=8,
               bbox_to_anchor=(0.5, -0.01))
    ks = ks_summary(run_dir)
    fig.text(0.01, 0.995, f"Hybrid-simulation check ({state}, rep {rep}; panels subsample m): "
             "stratified real hash scan vs analytic draws for the same candidates.\n"
             f"All states/reps/m: {ks['n_tests']} KS tests, {ks['n_p_lt_05']} with p < 0.05 "
             f"(≈{ks['expected']:.1f} expected by chance).", fontsize=8, color=MUTED, va="top")
    fig.tight_layout(rect=(0, 0.06, 1, 0.97))
    for ext in ("png", "pdf"):
        fig.savefig(os.path.join(out, f"fig_hybrid_validation_{state}.{ext}"), dpi=200,
                    bbox_inches="tight")
    plt.close(fig)


# Ordinal ramp (one hue, light -> dark = high eps -> low eps); lightest steps skipped so every
# line stays visible on white.
# First step darkened from #86b6ef (ramp 250) to #6da7ec (ramp 300) so eps = 0.1 survives print.
EPS_RAMP = ["#6da7ec", "#5598e7", "#2a78d6", "#1c5cab", "#104281", "#0d366b", "#082447"]


def fig_e3(rows, out):
    by_eps = defaultdict(list)
    for r in rows:
        by_eps[int(r["eps_index"])].append(r)
    fig, ax = plt.subplots(figsize=(6.4, 4.2))
    z = float(rows[0]["z"])
    for i, (ei, R) in enumerate(sorted(by_eps.items())):
        R = sorted(R, key=lambda r: int(r["c"]))
        col = EPS_RAMP[min(i, len(EPS_RAMP) - 1)]
        c = np.array([int(r["c"]) for r in R])
        eps = float(R[0]["eps_actual"])
        lab = f"ε = {eps:.1g} (t = {R[0]['threshold_t']}, FPR {float(R[0]["achieved_fpr"]):.2g})"
        ax.plot(c, [float(r["power_analytic"]) for r in R], color=col, linewidth=2, label=lab)
        ax.plot(c, [float(r["power_scan"]) for r in R], color=col, linestyle="none", marker="o",
                markersize=5, markerfacecolor="white", markeredgewidth=1.5)
        cstar = c_star(int(R[0]["S"]), eps, z)     # recomputed; saved c_star_z may predate fix
        if cstar >= c.min():
            ax.plot([cstar], [0.5], marker="x", color=col, markersize=9, markeredgewidth=2)
    ax.plot([], [], color=MUTED, linewidth=2, label="analytic power")
    ax.plot([], [], color=MUTED, linestyle="none", marker="o", markerfacecolor="white",
            label=f"real hash scan ({rows[0]['n_scan_trials']} trials/point)")
    ax.plot([], [], color=MUTED, linestyle="none", marker="x", markersize=8,
            label=f"c* = {z:.2f}·√(Sε(1−ε))/(1−ε) ≈ power 0.5")
    ax.set_xscale("log")
    ax.set_ylim(-0.02, 1.02)
    ax.set_xlabel("connections c on the targeted edge in W", color=INK)
    ax.set_ylabel(f"detection power at FPR ≤ {float(rows[0]['fpr_target']):.0%}", color=INK)
    _style(ax)
    # No in-image caption (it goes in LaTeX: Z2 attacker, S, discrete binomial null with achieved
    # FPR in the legend, z = 2.33 overlay vs z = 3 in the analysis table). Legend below, 3 columns,
    # so the axes span the full figure width.
    fig.tight_layout()
    h, l = ax.get_legend_handles_labels()
    fig.legend(h, l, loc="upper center", bbox_to_anchor=(0.5, 0.0), ncol=3, frameon=False,
               fontsize=7.5, handlelength=1.8, columnspacing=1.2)
    for ext in ("png", "pdf"):
        fig.savefig(os.path.join(out, f"fig_e3_power.{ext}"), dpi=200, bbox_inches="tight")
    plt.close(fig)


def c_star(S: int, eps: float, z: float) -> float:
    """Same as sim.e3.c_star (kept local so plotting has no simulator imports)."""
    return z * np.sqrt(S * eps * (1.0 - eps)) / (1.0 - eps)


# ------------------------------------------------------------------------------ poster figures
# 8 in wide, every text element >= 14 pt, legend below, no caption (caption goes on the poster).

POSTER_PT = 14
POSTER_LABEL = {
    "rotating": "Bloom, prototype (IW) hash",
    "rotating_wide": "Bloom, 64-bit hash (sim-only)",
    "keyed_c2": "Keyed, key leaked (C2)",
    "keyed_c1": "Keyed, no key (C1)",
}


def _poster_rc():
    return matplotlib.rc_context({"font.size": POSTER_PT, "axes.titlesize": POSTER_PT,
                                  "axes.labelsize": POSTER_PT, "xtick.labelsize": POSTER_PT,
                                  "ytick.labelsize": POSTER_PT, "legend.fontsize": POSTER_PT})


def _short_e(x: float) -> str:
    return f"{x:.0e}".replace("e-0", "e-")


def fig_e2_poster(rows, out, metric="delta_auc_norm"):
    conns = list(dict.fromkeys(r["conn_setting"] for r in rows))
    with _poster_rc():
        fig, axes = plt.subplots(1, len(conns), figsize=(8, 4.6), sharey=True, sharex=True,
                                 squeeze=False)
        for ax, conn in zip(axes[0], conns):
            R = [r for r in rows if r["conn_setting"] == conn]
            for state, ls, lab, col in (("exact", "--", "Exact log", INK),
                                        ("none", ":", "Nothing stored", MUTED)):
                v = [float(r[metric]) for r in R if r["state"] == state]
                if v:
                    ax.axhline(np.mean(v), color=col, linestyle=ls, linewidth=2, label=lab)
            for state in ("rotating", "rotating_wide", "keyed_c2", "keyed_c1"):
                st = STATE_STYLE[state]
                by_m = defaultdict(lambda: ([], []))
                for r in R:
                    if r["state"] == state:
                        by_m[r["m_bits"]][0].append(float(r["eps_actual"]))
                        by_m[r["m_bits"]][1].append(float(r[metric]))
                if not by_m:
                    continue
                pts = sorted((np.mean(e), np.mean(y)) for e, y in by_m.values())
                e, y = map(np.array, zip(*pts))
                sparse = state.startswith("keyed")
                ax.plot(e, y, color=st["color"], marker=st["marker"], markersize=9 if sparse else 7,
                        linewidth=0 if sparse else 2.5, label=POSTER_LABEL[state],
                        zorder=2 if sparse else 3)
            floors = [float(r["eps_floor"]) for r in R if r["state"] == "rotating" and r.get("eps_floor")]
            if floors:
                q = float(np.mean(floors))
                ax.axvline(q, color=STATE_STYLE["rotating"]["color"], linestyle=(0, (2, 2)), linewidth=1.8)
                ax.annotate(f"IW floor {q:.1e}".replace("e-0", "e-"), xy=(q, 0.08),
                            xycoords=("data", "axes fraction"), xytext=(5, 0),
                            textcoords="offset points", ha="left", va="bottom", rotation=90,
                            color=INK)
            ax.set_xscale("log")
            ax.set_xticks([1e-1, 1e-3, 1e-5])
            ax.set_title(conn, color=INK)
            _style(ax)
        axes[0][0].set_xlim(0.5, 2e-7)            # shared x, inverted: left = leaky
        axes[0][0].set_ylabel("Normalized ΔAUC" if metric == "delta_auc_norm" else "ΔAUC", color=INK)
        h, l = axes[0][0].get_legend_handles_labels()
        want = ("Exact log", "Nothing stored", POSTER_LABEL["rotating"], POSTER_LABEL["rotating_wide"],
                POSTER_LABEL["keyed_c2"], POSTER_LABEL["keyed_c1"])
        order = [l.index(x) for x in want if x in l]
        fig.supxlabel("Perimeter false-positive rate ε", color=INK, fontsize=POSTER_PT)
        fig.tight_layout()
        fig.legend([h[i] for i in order], [l[i] for i in order], loc="upper center", ncol=2,
                   frameon=False, bbox_to_anchor=(0.5, 0.0), handlelength=2.2, columnspacing=1.2)
        for ext in ("png", "pdf"):
            fig.savefig(os.path.join(out, f"fig_e2_poster_{metric}.{ext}"), dpi=300, bbox_inches="tight")
        plt.close(fig)


def fig_e3_poster(rows, out):
    by_eps = defaultdict(list)
    for r in rows:
        by_eps[int(r["eps_index"])].append(r)
    z = float(rows[0]["z"])
    with _poster_rc():
        fig, ax = plt.subplots(figsize=(8, 5.0))
        for i, (ei, R) in enumerate(sorted(by_eps.items())):
            R = sorted(R, key=lambda r: int(r["c"]))
            col = EPS_RAMP[min(i, len(EPS_RAMP) - 1)]
            c = np.array([int(r["c"]) for r in R])
            eps = float(R[0]["eps_actual"])
            ax.plot(c, [float(r["power_analytic"]) for r in R], color=col, linewidth=2.5,
                    label="ε = " + _short_e(eps))
            ax.plot(c, [float(r["power_scan"]) for r in R], color=col, linestyle="none", marker="o",
                    markersize=7, markerfacecolor="white", markeredgewidth=1.8)
            cs = c_star(int(R[0]["S"]), eps, z)
            if cs >= c.min():
                ax.plot([cs], [0.5], marker="x", color=col, markersize=12, markeredgewidth=2.5)
        ax.plot([], [], color=MUTED, linewidth=2.5, label="analytic")
        ax.plot([], [], color=MUTED, linestyle="none", marker="o", markerfacecolor="white",
                markersize=7, label="hash scan")
        ax.plot([], [], color=MUTED, linestyle="none", marker="x", markersize=10,
                markeredgewidth=2.5, label="c* (≈50% power)")
        ax.set_xscale("log")
        ax.set_ylim(-0.02, 1.02)
        ax.set_xlabel("connections c on the targeted edge", color=INK)
        ax.set_ylabel("detection power (false-alarm rate ≤ 1%)", color=INK)
        _style(ax)
        fig.tight_layout()
        fig.legend(*ax.get_legend_handles_labels(), loc="upper center", bbox_to_anchor=(0.5, 0.0),
                   ncol=3, frameon=False, handlelength=1.8, columnspacing=1.0)
        for ext in ("png", "pdf"):
            fig.savefig(os.path.join(out, f"fig_e3_poster.{ext}"), dpi=300, bbox_inches="tight")
        plt.close(fig)


def ks_summary(run_dir) -> dict:
    """Two KS tests (non-edges; edges) per saved (conn, rep, state, m) validation set."""
    z = np.load(os.path.join(run_dir, "scan_validation.npz"))
    ps = []
    for t in sorted({k.rsplit("__", 1)[0] for k in z.files}):
        xs, xa, lab, c = (z[f"{t}__{s}"] for s in ("x_scan", "x_analytic", "label", "c"))
        shift = 0 if "__keyed_c1__" in t else c[lab]
        for a, b in ((xs[~lab], xa[~lab]), (xs[lab] - shift, xa[lab] - shift)):
            if len(a):
                ps.append(stats.ks_2samp(a, b).pvalue)
    ps = np.array(ps)
    return {"n_tests": len(ps), "n_p_lt_05": int((ps < 0.05).sum()), "expected": 0.05 * len(ps),
            "min_p": float(ps.min()) if len(ps) else float("nan")}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir")
    ap.add_argument("--out")
    ap.add_argument("--only", choices=["all", "main", "poster"], default="all",
                    help="main = report figures, poster = poster figures only")
    a = ap.parse_args(argv)
    out = a.out or os.path.join(a.run_dir, "figures")
    os.makedirs(out, exist_ok=bool(a.out))      # default dir: never overwrite
    rows = load_rows(a.run_dir)
    if a.only == "poster":
        if rows[0]["exp_id"] == "E2":
            fig_e2_poster(rows, out)
        else:
            fig_e3_poster(rows, out)
    elif rows[0]["exp_id"] == "E2":
        fig_e2(rows, out)
        fig_e2(rows, out, "delta_auc_norm", "Normalized ΔAUC")
        for s in ("rotating", "keyed_c2", "keyed_c1"):
            fig_validation(a.run_dir, out, s)
        ks = ks_summary(a.run_dir)
        with open(os.path.join(out, "hybrid_ks_summary.txt"), "w") as f:
            f.write(f"KS tests (scan vs analytic; non-edges and edges per saved set): {ks['n_tests']}\n"
                    f"p < 0.05: {ks['n_p_lt_05']} (expected by chance: {ks['expected']:.1f})\n"
                    f"min p: {ks['min_p']:.3g}\n")
        print(open(os.path.join(out, "hybrid_ks_summary.txt")).read())
    elif rows[0]["exp_id"] == "E3":
        fig_e3(rows, out)
    print(f"figures in {out}")


if __name__ == "__main__":
    main()
