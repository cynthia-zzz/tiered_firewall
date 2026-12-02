# sim/ — offline reconstruction simulator

Pure Python/NumPy; no root, no kernel. Design decisions and metric definitions live in
`docs/THESIS_CONTEXT.md` §7 (single source of truth). This file is the how-to plus the
caveats that must accompany any result.

## Setup and tests

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt     # Windows (.venv/bin/... on Linux)
.venv/Scripts/python -m pytest sim/tests -q                  # includes E1 fidelity (kernel dumps)
```

## Run an experiment

```bash
.venv/Scripts/python -m sim.run sim/configs/e2_smoke.yaml    # -> experiments/E2/<timestamp>_smoke/
.venv/Scripts/python -m sim.plot experiments/E2/<run_dir>    # -> <run_dir>/figures/
.venv/Scripts/python -m sim.plot <run_dir> --only poster --out <run_dir>/figures_poster
.venv/Scripts/python -m sim.tables experiments/E2/<run_dir>  # -> figures/headline_table.{csv,md}
.venv/Scripts/python -m sim.tables experiments/E2/<run_dir> --memory   # -> figures/memory_table.{csv,md}
.venv/Scripts/python -m sim.robust <robust_run> <full_run>    # -> <robust_run>/figures/ (Zipf-s robustness)
```

Each run directory holds a frozen `config.yaml`, `meta.json` (git commit + dirty flag,
package versions, timings), `results.csv`, and `scan_validation.npz`. Runs never overwrite
existing directories; plots are made only from saved files.

## Modules

| File | Role |
|---|---|
| `hashing.py` | Vectorized IW hash (`mix32`, `flow_hash`, seeds `0x9e3779b9·(i+1)`), byte-order helpers, sim-only keyed BLAKE2b |
| `bloom.py` | `BloomFilter`, `RotatingBloom` (k_f live filters; union ε from the snapshot by inclusion–exclusion, plus the IW 32-bit floor); hash kinds iw / wide / keyed |
| `workload.py` | Synthetic G_W: Zipf destinations, per-host degree, connections per edge, ephemeral ports, epochs; Z1 prior |
| `states.py` | exact / rotating / rotating_wide / keyed_c1 / keyed_c2 / none, as seen by the attacker; real scan + analytic counts |
| `attacks.py` | Z1 candidates, stratified hybrid counts, c = 1 log-LR, prior log-odds |
| `metrics.py` | AUC (mid-rank), ΔAUC, normalized ΔAUC, precision/recall at 1% FPR, precision at top 100 |
| `e3.py` | E3: Z2 targeted test, power vs c per ε (analytic + real scans) |
| `run.py`, `config.py`, `plot.py` | Runner (`--jobs N`), config validation, figures (report + `--only poster`) |
| `tables.py` | E2 headline table: metrics interpolated in log ε per rep, mean ± sd |; memory table (bits per stored flow per leakage target)
| `robust.py` | Robustness summary across workload variants (figure + table) |

## The IW hash has a 32-bit floor

`flow_hash` (eBPF and `hashing.py`, bit-identical) folds the 5-tuple into one 32-bit state and
XORs each seed into that same state, so all k hash functions are functions of one 32-bit value.
A query whose state equals a stored flow's matches on all k bits, so the FPR is at least
q = n/2^32 no matter how large m is:

    ε = q + (1 − q)·ε_bloom,   q = n̂ / 2^32   (n̂ = cardinality estimate from fill)

Edge level: one scan over S ports picks up ≈ S·n/2^32 false matches per non-edge from the
floor alone (≈ 2.6 at n = 400k flows, S = 28,232). The sim uses this ε everywhere (x-axis,
attacker LR, analytic draws); results.csv has `eps_bloom` and `eps_floor` separately.
`rotating_wide` is a sim-only 64-bit-state hash without the floor, used to continue E2 below
it. Tests: `tests/test_floor.py`.

A second symptom of the same shared 32-bit state: in the hybrid check, real IW-hash scans run
~1% above the analytic draws in the Bloom term at moderate ε (KS excess in E2 full run:
26/210 IW tests vs 3/210 for the 64-bit hash). Measured impact on ΔAUC ≤ 0.0012
(recomputed with all-analytic counts; see the E2 run's PROVENANCE.txt).

## Known issues

- `precision_at_top100_*` in runs before 2026-12-01 used a single random tie-break, which
  dominates when many candidates share a prior score. Per-candidate scores are not saved, so
  those columns cannot be recomputed; do not use them in figures. `metrics.precision_at_top`
  now returns the exact expectation under random tie-breaking.
- `c_star_z` in E3 runs before 2026-12-01 omits the 1/(1 − ε) factor; `plot.py` recomputes
  c* = z·sqrt(Sε(1−ε))/(1−ε) from eps_actual, S and z.

## Caveats to state with every result

- **Z1 prior uses the true destination popularity** of the generator (optimistic for the
  attacker, hence conservative for privacy).
- **`exact` is an exact log of all flows in W** (upper bound), not live connections only.
- **IW filter omitted from E2:** built from one window W = k_f·Δ it is identical to the
  rotating filter. Its difference (retained history) is E6.
- **Keyed states use a sim-only BLAKE2b PRF**; there is no eBPF counterpart.
- **`keyed_c1` is the rational C1 attacker:** it lacks the key and ignores the filter
  (combined = prior, ΔAUC = 0). Its state-only AUC (wrong-key scan, expect 0.50) and
  `delta_auc_naive_c1` (naive attacker applying the c = 1 LR to wrong-key counts) are
  diagnostics. Keyed states run on a reduced grid (3 ε targets, 3 reps).
- **Common random numbers:** each rep's graph is shared by all conns-per-edge settings;
  settings differ only in c per edge.
- **m is a power of two** (the sim masks like eBPF), chosen per setting to cover
  ε ≈ 3e-7 … 0.2 at every factor of 2 (`m_grid.json`); figures use ε_actual.
- **Workload parameters marked `TODO-cite` are placeholders**, not measurements.
- **Hybrid simulation:** only a stratified subsample of candidates is hash-scanned; the
  rest use analytic draws (non-edge ~ Binomial(S, ε), edge = c + Binomial(S − c, ε)).
  The `fig_hybrid_validation_*` figures and `tests/test_hybrid.py` check agreement; report
  the aggregate from `figures/hybrid_ks_summary.txt` (number of KS tests, number with
  p < 0.05, expected by chance).
