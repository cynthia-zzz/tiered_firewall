"""E2 robustness summary (destination popularity Zipf s), from SAVED results only.

Combines a robustness run (workload variants, e.g. s = 0.8 and 1.2) with the full E2 run as the
s = 1.0 baseline, restricted to the robustness run's conns settings and graph indices (same seeds,
so graphs 0..n-1 are paired across s). Writes to <robust_run>/figures/:
  fig_e2_robust_norm.{pdf,png}   normalized dAUC vs eps, one panel per conns setting, one line per s
  robust_table.{csv,md}          prior-only AUC, coverage, normalized dAUC at eps in TARGETS

Usage:  python -m sim.robust experiments/E2/<robust_run> experiments/E2/<full_run>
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

from sim import tables  # noqa: E402
from sim.plot import INK, MUTED, _style  # noqa: E402

TARGETS = (1e-2, 1e-3, 1e-4)
# Ordered variable -> one hue, light to dark (blue ramp steps 300 / 450 / 650), plus markers.
S_STYLE = {0.8: ("#6da7ec", "o"), 1.0: ("#2a78d6", "s"), 1.2: ("#104281", "D")}


def load(path):
    with open(os.path.join(path, "results.csv")) as f:
        return list(csv.DictReader(f))


def combined_rows(robust_dir, full_dir):
    rob = load(robust_dir)
    conns = list(dict.fromkeys(r["conn_setting"] for r in rob))
    reps = {r["rep"] for r in rob}
    states = {r["state"] for r in rob}
    base = [dict(r, variant="s1.0", dest_zipf_s="1.0") for r in load(full_dir)
            if r["conn_setting"] in conns and r["rep"] in reps and r["state"] in states]
    return rob + base, conns


def by_s(rows):
    out = defaultdict(list)
    for r in rows:
        out[float(r["dest_zipf_s"])].append(r)
    return dict(sorted(out.items()))


def fig(rows, conns, out):
    groups = by_s(rows)
    fig_, axes = plt.subplots(1, len(conns), figsize=(4.4 * len(conns), 3.8), sharey=True,
                              sharex=True, squeeze=False)
    for ax, conn in zip(axes[0], conns):
        ax.axhline(1.0, color=INK, linestyle="--", linewidth=1.5, label="Exact log (upper bound)")
        ax.axhline(0.0, color=MUTED, linestyle=":", linewidth=1.5, label="Nothing stored (prior only)")
        for s, R in groups.items():
            col, mk = S_STYLE.get(s, ("#5598e7", "^"))
            for state, kw in (("rotating_wide", dict(linewidth=2, markersize=6, label=f"s = {s:g}")),
                              ("rotating", dict(linewidth=0, markersize=7, markerfacecolor="white",
                                                markeredgewidth=1.5))):
                by_m = defaultdict(lambda: ([], []))
                for r in R:
                    if r["conn_setting"] == conn and r["state"] == state:
                        by_m[r["m_bits"]][0].append(float(r["eps_actual"]))
                        by_m[r["m_bits"]][1].append(float(r["delta_auc_norm"]))
                if by_m:
                    pts = sorted((np.mean(e), np.mean(y)) for e, y in by_m.values())
                    e, y = map(np.array, zip(*pts))
                    ax.plot(e, y, color=col, marker=mk, **kw)
        ax.set_xscale("log")
        ax.set_title(f"conns per edge: {conn}", color=INK, fontsize=10)
        ax.set_xlabel("Perimeter FPR ε (union of live filters)", color=INK)
        _style(ax)
    axes[0][0].invert_xaxis()
    axes[0][0].set_ylabel("Normalized ΔAUC", color=INK)
    h, l = axes[0][0].get_legend_handles_labels()
    h.append(plt.Line2D([], [], color=MUTED, marker="o", linestyle="none", markerfacecolor="white"))
    l.append("IW hash (same s), ends at its floor")
    fig_.tight_layout()
    fig_.legend(h, l, loc="upper center", bbox_to_anchor=(0.5, 0.0), ncol=3, frameon=False, fontsize=8.5)
    for ext in ("png", "pdf"):
        fig_.savefig(os.path.join(out, f"fig_e2_robust_norm.{ext}"), dpi=200, bbox_inches="tight")
    plt.close(fig_)


def table(rows, conns):
    out = []
    for s, R in by_s(rows).items():
        head = {(r["conn_setting"], r["eps"]): r for r in tables.headline(R)}
        for conn in conns:
            none = [r for r in R if r["conn_setting"] == conn and r["state"] == "none"]
            row = {"dest_zipf_s": s, "conn_setting": conn, "n_reps": len(none),
                   "auc_prior_mean": float(np.mean([float(r["auc_prior"]) for r in none])),
                   "coverage_mean": float(np.mean([float(r["coverage"]) for r in none]))}
            for t in TARGETS:
                h = head[(conn, t)]
                row[f"norm_dauc_{t:.0e}_mean"] = h["delta_auc_norm_mean"]
                row[f"norm_dauc_{t:.0e}_sd"] = h["delta_auc_norm_sd"]
                row[f"source_{t:.0e}"] = h["source"]
            out.append(row)
    return out


def write_table(tab, out, robust_dir, full_dir):
    csv_path, md_path = (os.path.join(out, f"robust_table.{x}") for x in ("csv", "md"))
    for p in (csv_path, md_path):
        if os.path.exists(p):
            raise FileExistsError(f"{p} exists; refusing to overwrite")
    with open(csv_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(tab[0]))
        w.writeheader()
        w.writerows(tab)
    lines = ["# E2 robustness: destination popularity (Zipf s)", "",
             f"Sources: `{robust_dir}/results.csv` (s = 0.8, 1.2) and `{full_dir}/results.csv`",
             "(s = 1.0, same graph indices and seeds). Generated by `python -m sim.robust`, no rerun.",
             "Normalized ΔAUC interpolated in log ε within each graph (IW hash above its floor, sim-only",
             "64-bit hash below), mean ± sd over graphs. Prior-only AUC and coverage do not depend on ε.",
             "",
             "| s | conns/edge | prior-only AUC | coverage | norm. ΔAUC @ 1e-2 | @ 1e-3 | @ 1e-4 |",
             "|---|---|---|---|---|---|---|"]
    for r in tab:
        cells = [f"{r[f'norm_dauc_{t:.0e}_mean']:.2f} ± {r[f'norm_dauc_{t:.0e}_sd']:.2f}" for t in TARGETS]
        lines.append(f"| {r['dest_zipf_s']:g} | {r['conn_setting']} | {r['auc_prior_mean']:.3f} | "
                     f"{r['coverage_mean']:.2f} | " + " | ".join(cells) + " |")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return csv_path, md_path


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("robust_run")
    ap.add_argument("full_run")
    a = ap.parse_args(argv)
    out = os.path.join(a.robust_run, "figures")
    os.makedirs(out, exist_ok=True)
    rows, conns = combined_rows(a.robust_run, a.full_run)
    fig(rows, conns, out)
    clean = lambda p: p.replace("\\", "/").rstrip("/")  # noqa: E731
    for p in write_table(table(rows, conns), out, clean(a.robust_run), clean(a.full_run)):
        print("wrote", p)
    print("wrote", os.path.join(out, "fig_e2_robust_norm.{pdf,png}"))


if __name__ == "__main__":
    main()
