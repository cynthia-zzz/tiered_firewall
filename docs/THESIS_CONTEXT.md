# Thesis context (handoff for coding agents and new sessions)

Last updated: 2026-12-01. Keep this file current; it is the single source of
truth for decisions made so far. Read AGENTS.md first for repo rules.

## 1. Where things live

| Thing | Location | Status |
|---|---|---|
| Interim report (master copy) | Overleaf project (LaTeX: `main.tex`, `chapters/`, `references.bib`) | Chapters 1–8 drafted; 9–10 are TODO |
| Earlier report draft | Doc "ECE 498 Interim Report — Draft" | Superseded by Overleaf; do not edit |
| IW report | ECE 399 report, April 2026 (cited as `zhang2026iw`) | Final |
| Prototype | `bpf/`, `user/loader.c`, `scripts/` | IW state; see gaps in §5 |
| Reproduction notes | `docs/test_*.md`, `docs/functionality_demo_trace.md` | Current |
| Simulator | `sim/` | E1, E2, E3 done (tag `fall-results-2026-12-01`); see §7 Results summary |

## 2. Deadlines

- Poster printing request: **Tue Dec 8, noon**. Poster session: **Thu Dec 10, 1:00 pm**, Friend Center 113.
- Interim report: **Tue Dec 15, 11:59 pm**, PDF to advisers + UG office form.
- Senior thesis due Apr 12, 2027.

## 3. Research question and framing

> Given compromised firewall state, how much of the underlying communication
> graph can an adversary reconstruct, and how can tiered firewall state be
> designed to bound that leakage while preserving correct filtering?

- Communication graph G_W = (V, E_W) over a past window W. Edge (u, v): internal
  host u talked to external endpoint v. Edge frequency and timing also sensitive.
- Adversary gets state O_C under compromise class C, holds auxiliary knowledge Z,
  runs A(O_C, Z). **Leakage = improvement over the Z-only baseline.**
- Central tension: the Bloom filter false-positive rate ε is both the privacy
  knob and the fraction of unsolicited traffic admitted past the perimeter.
- Contribution type: applied security measurement + design study, not new crypto.

## 4. Decisions made (do not relitigate without asking Cynthia)

| Decision | Detail |
|---|---|
| Threat model | After-the-fact (snapshot) compromise. We protect the past, not the future. |
| Compromise classes | C1 state-only leak (no keys); C2 full memory snapshot (state + keys); C3 repeated snapshots; C4 persistent (out of scope after t*). |
| Attacker knowledge | Z0 address space only; Z1 internal hosts + popular destinations/ports; Z2 targeted pair; Z3 Z1/Z2 + traffic stats and OS port-selection algorithm. Hash functions public (Kerckhoffs). |
| Deployment | Campus/enterprise perimeter (approximate tier) + exact verifier at endpoint (baseline) or department gateway (spring). |
| Assumptions | A1 symmetric routing; A2 **no NAT at the perimeter** (NAT, if any, inside a verifier's domain); A3 every protected host behind a verifier; A4 IPv4/TCP baseline. |
| NAT | Keep A2 as a scope limit. Chapter 9 gets one paragraph: a border NAT holds exact state and cancels the perimeter's privacy benefit, so NAT must move inward. Do not build NAT support. Princeton evidence for that paragraph: see §4a. |
| Aging | k_f rotating Bloom filters (k_f = 2 baseline), epoch Δ. Retention bound k_f·Δ by construction. |
| Insertion | By direction (interface), not TCP flags. Perimeter: outbound SYN on inside interface. Endpoint verifier: TC egress hook. |
| Privacy metric | IW "attacker confidence" with P = 1e-6 is retired (it measured the prior). Report advantage over Z-only baseline; per-query effect is likelihood ratio 1/ε. |
| m units | Bloom size m is always in **bits**. IW tables labelled log2(m) as m — do not propagate. |
| Keyed/PRF state | Spring. Helps under C1, not C2 (key in memory). Matters most for a gateway verifier; endpoint verifier adds little beyond the socket table. |
| Citations | Numbered in order of appearance (natbib + unsrtnat). All `references.bib` entries have DOI or URL. Source-by-source claim check still pending. |
| Edge definition (sim) | v = (dst IP, dst port). Each destination has one service port (mostly 443; some 80/53/22), so this equals the host-level graph. Multi/unknown destination ports belong to E4, not E2. |
| Bloom k | k = 3 for all main curves (matches prototype). No k* curves this fall. |
| Exact table (sim) | Defined as an exact log of **all flows in W** (upper bound), not live connections only. State this in README/config. |
| Keyed PRF (sim) | Keyed BLAKE2b, labelled sim-only (not in eBPF). Hash parity applies to the unkeyed IW hash only. |
| Z3 | Deferred. If E4 runs this fall, model Z3 as a narrowed port range S' < S. |
| Workload params | Placeholders marked `TODO-cite` are acceptable for fall; every figure must regenerate from its saved config. |

## 4a. Princeton campus addressing and NAT (observed 2026-11-29)

- Public space (OIT "IP Network Ranges at Princeton University", csguide.cs.princeton.edu/access/campusipranges):
  128.112.0.0/16, 140.180.0.0/16, 204.153.48.0/22, plus smaller 12.161.x / 66.180.x blocks. AS88.
  Campus also uses all RFC 1918 space; OIT reserves 192.168.0.0/24 and 172.17.0.0/16 for departmental private nets.
  OIT page does not mention NAT.
- **eduroam measurement (one laptop, one location):** the client received a private 10.x
  address and only link-local IPv6; its outbound IPv4 appears on the Internet as an address in
  Princeton's 140.180.0.0/16 space. So eduroam IPv4 is NATed to Princeton public space.
- Traceroute to a public resolver: two private hops (access gateway, campus core), then the
  first public hop in Princeton's 204.153.48.0/22 border range, then upstream (Internet2).
  Translation happens within ~2 hops of the campus edge, i.e. effectively at the perimeter for
  wireless clients.
- Implication: A2 holds for wired hosts with public addresses; it does **not** hold for eduroam,
  whose outbound flows pass a NAT keeping exact per-flow state near the border. Use in the Ch. 9
  NAT paragraph as a concrete example. Not yet confirmed with OIT (where the NAT sits, pool size);
  single-location measurement only — note as an observation, not a citation.

## 5. IW prototype facts (verified)

- Both tiers in one XDP program with shared maps on one host.
- Insertion triggered by `syn && !ack` regardless of direction → outside hosts can write state.
- Only SYN and SYN-ACK handled; everything else `XDP_PASS`.
- Bloom filter never cleared; exact map entries deleted on SYN-ACK (≤ 60 s TTL).
  So in the IW prototype the *Bloom filter* retained more history than the exact map.
- Hash: `mix32` / `flow_hash`, seeds `0x9e3779b9 * (i+1)`, k = 3, keys in network byte order.
- **32-bit collision floor (found 2026-11-30):** `flow_hash` XORs the per-field mixes into one
  32-bit state and XORs the seed into that same state (`bpf/xdp_tcp_pipeline.c:178-185`).
  The k hash functions are therefore functions of one 32-bit value: any query whose state
  equals a stored flow's matches on all k positions. FPR ≥ n/2^32 whatever m is
  (q + (1 − q)·ε_bloom, q = n/2^32). Verified in the sim: scan FPR = n/2^32 at m = 2^30 for
  n = 40k and 400k. At E2 full scale (~400k flows per W) the floor is ~1e-4. Fixing it means
  changing the eBPF hash (invariant 1: update every consumer, rerun the fidelity check).
  **Edge-level consequence:** scanning one candidate edge over S ports adds ≈ S·n/2^32 false
  matches per non-edge scan from the floor alone (≈ 2.6 at n = 400k, S = 28,232), however
  large m is. Leakage itself tracks ε: in the E2 trial (2026-12-01) ΔAUC vs ε_actual is the
  same curve for the IW, sim-only 64-bit and keyed-C2 hashes; the floor only limits how low
  ε the prototype hash can go.
- **Fidelity (E1, done):** Python recomputation reproduces all 20 saved bpftool dumps
  bit-for-bit (10 configurations). Python hash == eBPF hash.
- Exact-tier load (only surviving run, 2^12 bits, n = 1000): 1,374 / 10,000 unsolicited
  SYN-ACKs (13.74%) reached the exact tier; all rejected.
- Data provenance: `bloom_m11_n1000.json` and `results/bloom_sim_m11_n1000.txt` actually
  hold a 2^12-bit run. Real 2^11 dump is `bloom_m11_n1000_check.json`; IW-reported
  2^11 numbers (ε = 0.457) come from `bloom_sim_m11_n1000_report.txt`. Do not delete.
- Earlier IW sim showed P(real | positive) = 0.42 at 1,000 real vs 10,000 fake, 2^12 bits.

## 6. Key analysis (report §7.1)

Edges vs flows: testing one edge means testing all S candidate source ports
(Linux default range 32768–60999, S = 28,232).

- P(false edge) = 1 − (1 − ε)^S
- Non-edge match count ≈ Binomial(S, ε); an edge with c connections has c + Binomial(S − c, ε),
  i.e. its mean is higher by c·(1 − ε) (its own c ports always match, replacing c ports that
  would have matched at rate ε).
- Edge detectable at ~z sd when c ≳ z·sqrt(S·ε·(1 − ε)) / (1 − ε) (corrected 2026-12-01;
  the 1/(1 − ε) matters only at large ε).

| ε | P(false edge) | FP ports (mean ± sd) | conns to stand out (z = 3) |
|---|---|---|---|
| 0.14 | ≈ 1.00 | 3953 ± 58 | ~200 |
| 1e-3 | ≈ 1.00 | 28 ± 5 | ~16 |
| 1e-4 | 0.94 | 2.8 ± 1.7 | ~5 |
| 1e-6 | 0.03 | ~0 | 1 |

Hypothesis: tiered state hides rare edges but leaks frequent ones; threshold ∝ sqrt(S·ε).
Our membership scan is a "dictionary attack" in the sense of Sengupta et al. (TKDE 2018);
our contribution is doing it at edge level with unknown source ports.

Other formulas: ε ≈ (1 − e^(−kn/m))^k; k* = (m/n) ln 2; m = −n ln ε / (ln 2)^2;
cardinality estimate n̂ = −(m/k) ln(1 − X/m); n ≈ λΔ per filter.

## 7. Simulator spec (next task, `sim/`)

Offline Python (NumPy). No root, no kernel. Reuse the IW hash (must match bit-for-bit).

**Firewall states:** (1) exact table (upper bound); (2) IW Bloom filter, no rotation;
(3) rotating Bloom filter, k_f = 2, epoch Δ; (4) keyed rotating filter, key not leaked (C1);
(5) keyed, key leaked (C2) — statistically equivalent to (3) (not bit-identical: different hash); (6) nothing stored (Z-only lower bound).

**Attacks:** membership scan (Z1, score edge by match count over S ports);
targeted likelihood-ratio test (Z2, binomial null); informed scan (Z3, edge prior +
narrowed port distribution); snapshot differencing (C3); cardinality estimate.

**Metrics (decided 2026-11-29; implement exactly):**

Candidate set C = Z1 host list × top-K destinations. C+ = true edges in C, C− = non-edges
in C. Every attack outputs one score per candidate.

1. **AUC** = P(score(true edge) > score(non-edge)), ties count 1/2. Implement as
   Mann–Whitney U with mid-ranks (identical to `sklearn.metrics.roc_auc_score`; test the two
   agree). Three per config: prior-only, state-only, combined.
2. **Headline: ΔAUC** = AUC(combined) − AUC(prior-only). Also report
   **normalized ΔAUC** = ΔAUC / (1 − AUC(prior-only)).
3. **Precision and recall at 1% FPR:** threshold = 99th percentile of C− scores; flag
   candidates strictly above it; record the tie count at the threshold. Report for
   combined and prior-only.
4. **Precision at top 100:** fraction of the 100 highest-scoring candidates that are true
   edges; ties at the cutoff broken randomly with a fixed seed. Report for combined and
   prior-only.
5. **Coverage** = |C+| / |E_W| (fraction of true edges the attacker could even consider).
6. Results file, per config: all of the above, |C+|, |C−|, ε_actual, and the seed.

Dropped for fall: connection-weighted recall, top-k destination recovery per host.
Still planned for later experiments: cardinality error, recoverable age (bounded by
k_f·Δ; E6). Security side: ε (perimeter leak), false negatives (must be 0), verifier
load (legit + ε·A).

**Workload:** synthetic; Zipf destination popularity; heavy-tailed connections per
edge (parameters to be sourced from published measurements and cited); ports from
Linux ephemeral range or an RFC 6056 algorithm; sweep λ, Δ, m so ε spans ~1e-6 to 0.5.
Optional validation against a public anonymized trace (e.g., MAWI).

**Experiments:**

| ID | Question | Status |
|---|---|---|
| E1 | Simulator matches kernel? | Done |
| E2 | Leakage vs ε per state and attacker | Done 2026-12-01 (see results summary below) |
| E3 | Connections needed for edge detection | Done 2026-12-01 (see results summary below) |
| E4 | Effect of source-port entropy S | Spring |
| E5 | Repeated snapshots | Spring |
| E6 | Rotation bounds recoverable age | Spring |
| E7 | Runtime cost | Spring |

**Central figure:** x = perimeter leak rate ε, y = edge AUC advantage, one curve per
state × attacker level.

**E1 test:** `python -m pytest sim/tests/test_fidelity.py` (reuses
`scripts/bloom_attacker_sim.py`, infers filter size from the dump, read-only) → 21 passed
(20 dumps + dump-count check), verified 2026-11-29.

### E2 design (decided 2026-11-29)

- Attacker: Z1 only. Candidates = Z1 host list × top-K destinations. Report AUC over
  the candidate set **and** candidate-set coverage of true edges.
- All states built from the same single window W = k_f·Δ. In E2 the IW filter and the
  rotating filter are therefore identical → drop the IW filter from E2 (one-line note in
  figure caption/README); its difference is shown in E6 (recoverable age, saturation).
- Rotating state: attacker queries both live filters; x-axis ε = FPR of their union.
  Compute it from the snapshot by inclusion–exclusion over the filters' actual bit
  intersections, f_A^k + f_B^k − f_AB^k (attacker-computable). Do **not** use
  1 − Π(1 − f_i^k): it assumes independent bit sets, and at high fill the realized overlap
  makes it visibly wrong (smoke run 2026-11-29: 0.9758 vs empirical 0.9739; this skewed the
  hybrid sim). Single-filter fill^k is unbiased (tested).
- Exact table and nothing-stored plotted as horizontal reference lines.
- Score = log prior odds (destination popularity) + log LR of match count
  (non-edge ~ Binomial(S, ε); edge: c ≥ 1 under Z1).
- Report three AUCs per config: prior-only, state-only, combined.
  **Headline = combined − prior-only.**
- Run at 2–3 settings of the connections-per-edge distribution (drives detectability).
- Keyed states, automated tests: C1 edge-AUC advantage ≈ 0 (attacker can only
  estimate cardinality, tested with a wrong-key attacker). C2 cannot equal the unkeyed
  filter bit-for-bit (BLAKE2b and mix32 set different bits), so two tests: (a) exact — with
  the leaked key, attacker match counts equal the filter's own membership answers on every
  candidate; (b) statistical — C2 AUCs match the unkeyed rotating filter within seed-to-seed
  spread at the same m and n.
- Hybrid simulation: full hash scan over all S ports on a random subsample of candidates
  (a few thousand); for the rest, sample counts analytically — non-edge ~ Binomial(S, ε_actual),
  true edge with c conns = c + Binomial(S − c, ε_actual), with ε_actual from the real filter
  fill. Include a validation figure showing scanned and sampled count distributions agree.
  The scanned subsample must be **stratified** (e.g., half true edges, half non-edges), since
  true edges are rare and an unstratified sample barely tests them. Cap c at S (ports drawn
  without replacement per edge).
- Z1 edge likelihood uses the minimal alternative c = 1: P(x | edge) uses x − 1 ~
  Binomial(S − 1, ε), so LR ∝ x / (S·ε). x = 0 gives LR = 0 (score −∞): an edge in W always
  matches, so zero matches rules it out. Handle −∞ explicitly (ties at −∞ count 1/2 in AUC).
- Workload caveat: Z1's prior uses the true destination popularity (optimistic for the
  attacker, so conservative for privacy). Say so in the report.

**E2 revisions after the smoke run (decided 2026-11-30):**

1. **Common random numbers.** Draw the graph (hosts, degrees, destinations, service ports)
   once per rep; every conns-per-edge setting assigns connections on that same graph.
   Implementation: c_e = F⁻¹_setting(u_e) with one shared uniform per edge (monotone
   coupling), and per-edge port/time streams, so a larger c extends the same ports and times.
2. **ε grid.** The sim indexes bits with h & (m − 1) like eBPF, so m stays a power of two,
   but at **every factor of 2**. Per conns setting, run every 2^j whose predicted union ε
   (rep-0 flow counts) lies in [3e-7, 0.2]; record the chosen m in `m_grid.json`. Plot against
   ε_actual with a shared x-axis across panels.
3. **C1 = rational attacker:** lacks the key, so it ignores the filter (combined = prior,
   ΔAUC = 0); the caption says so. Keep state-only AUC (expect 0.50). Diagnostic column
   `delta_auc_naive_c1` = ΔAUC of a naive attacker applying the c = 1 LR to wrong-key counts.
   C1 validation panels plot x, not x − c.
4. **Runtime.** Keyed states are sanity checks on a reduced grid: ε targets {1e-1, 1e-3, 1e-5}
   (nearest power of two), 3 reps. Rotating/exact/none: full grid, 5 reps. `--jobs N` runs
   (rep, setting, state group) units in parallel. Bloom bits are stored packed (16 MiB at 2^27).
6. **ε accounting with the IW floor (implemented 2026-11-30):** ε_actual = q + (1 − q)·ε_bloom,
   q = n̂/2^32 from the attacker-computable cardinality estimate (IW hash only; 0 for the
   keyed and sim-only wide hashes). Used for the x-axis, the attacker's LR, and analytic draws.
   results.csv also has eps_bloom and eps_floor. The IW m-grid stops once ε_bloom < 0.1·q.
   **Decided 2026-12-01:** include `rotating_wide` on the full E2 grid, labelled "sim-only
   64-bit hash (no 32-bit floor)". IW curves end at their floor, marked with an annotation
   ε_floor = n/2^32; rotating_wide continues below it. Keyed states drawn as markers only.
5. **Hybrid check reporting:** KS results in aggregate (number of tests, number with
   p < 0.05, expected by chance) in the validation-figure caption and
   `figures/hybrid_ks_summary.txt`.

### E3 design (decided 2026-11-29)

- Attacker: Z2 (targeted pair), binomial-null likelihood-ratio test.
- Figure: detection power at fixed FPR (1%) vs c, one curve per ε, analytic threshold
  c* = z·sqrt(S·ε·(1−ε))/(1−ε) overlaid with z = 2.33 (one-sided 1%; the curves cross ≈ 50%
  power there; 1/(1−ε) added 2026-12-01). Caption notes the §6 table used z = 3. Binomial null
  is discrete: report the achieved FPR (≤ 1%), no randomized test.

### Results summary (fall, tag `fall-results-2026-12-01`)

Runs: E2 `experiments/E2/20261201-021649_full` (5 graphs; keyed states 3 graphs, reduced
grid); E3 `experiments/E3/20261201-031458_full` (200 real-scan trials per point). Both at
commit b25ef50 (meta.json "dirty" is a false positive; see PROVENANCE.txt). Synthetic
workload with TODO-cite parameters: 500 hosts, 10k destinations, ~17.9k true edges, Z1
candidates = hosts × top-1000 destinations (coverage 0.69), prior-only AUC 0.818.

- **E2 headline** (`figures/headline_table.md`; normalized ΔAUC, mean over graphs, sd ≤ 0.01):

  | ε | light | mid | heavy |
  |---|---|---|---|
  | 1e-2 | 0.01 | 0.06 | 0.07 |
  | 1e-3 | 0.09 | 0.19 | 0.30 |
  | 1e-4 | 0.35 | 0.48 | 0.69 |
  | 1e-5 (64-bit hash) | 0.78 | 0.87 | 0.94 |

  Leakage is negligible at ε ≥ 1e-2 and approaches the exact-log bound by ε ≈ 1e-6. At equal
  ε, heavier per-edge traffic leaks more (supports "hides rare edges, leaks frequent ones").
  ΔAUC vs ε is one curve for the IW, sim-only 64-bit and keyed-C2 hashes; the IW hash cannot
  go below its floor n/2^32. Measured floor (min–max over 5 graphs; mean): light
  1.6e-5–1.8e-5 (1.8e-5), mid 8.9e-5–1.0e-4 (9.4e-5), heavy 8.5e-5–9.7e-5 (9.1e-5). Heavy's
  floor is slightly below mid's because heavy stores fewer flows per window (mean 389k vs
  405k): its connections-per-edge distribution has a heavier typical edge (median 8 vs 2;
  45% vs 23% of edges with ≥ 10 connections) but a lower mean (23.3 vs 24.2), since mid's
  Zipf tail puts more connections on a few very busy edges. The setting names describe the
  typical edge, not total volume. C1 (no key): state-only AUC 0.495–0.504, ΔAUC 0 by
  construction.
- **No practical gain at the 1%-FPR operating point for leaky filters:** at ε = 1e-2,
  combined precision at 1% FPR (0.38–0.39) equals prior-only precision (0.39) in all three
  settings, so the snapshot gives the attacker no practical gain there; the same holds for
  light at ε = 1e-3 (0.39 vs 0.39). (Recall at that operating point moves only from 0.25 to
  0.26–0.28.) Gains appear from ε ≈ 1e-4 down (precision 0.45–0.54 at 1e-4; 0.56–0.65 at 1e-5).
- **Current report figures** (cite these; all regenerated from saved results):
  `experiments/E2/20261201-021649_full/figures_v2/fig_e2_delta_auc_norm.{pdf,png}`,
  `experiments/E2/20261201-021649_full/figures_v2/fig_e2_delta_auc.{pdf,png}`,
  `experiments/E3/20261201-031458_full/figures_v4/fig_e3_power.{pdf,png}`. Poster:
  `experiments/E2/20261201-021649_full/figures_poster_v2/fig_e2_poster_delta_auc_norm.*`,
  `experiments/E3/20261201-031458_full/figures_poster_v2/fig_e3_poster.*`. Tag
  `fall-results-2026-12-01` points to c69c47c (the commit with these figures; not pushed).
- **E3:** connections needed for ≥ 50% detection power at 1% FPR: ε = 1e-1 → ~180,
  1e-2 → 45, 1e-3 → 16, 1e-4 → 6, 1e-5 → 3, 1e-6 → 2 (grid values). Real scans match the
  analytic power within 0.05; empirical FPR ≤ 0.02 with 200 trials.
- **E2 robustness to destination popularity** (2026-12-02; `experiments/E2/20261202-131616_robust`,
  `figures/robust_table.md`, `figures/fig_e2_robust_norm.*`): Zipf s ∈ {0.8, 1.0, 1.2}, light and
  heavy, 3 graphs each (s = 1.0 from the full run, same seeds). Prior-only AUC and coverage move a
  lot (0.763 → 0.856; 0.53 → 0.80), but normalized ΔAUC barely moves: at ε = 1e-2 light 0.01–0.02,
  heavy 0.06–0.09; at 1e-3 light 0.08–0.10, heavy 0.27–0.33; at 1e-4 light 0.33–0.37, heavy
  0.66–0.72; at 1e-5 0.78–0.95; at the smallest ε (≈ 1e-6) 0.99 for every s. Flatter popularity
  (s = 0.8) leaks slightly more (≤ 0.04 vs s = 1.0, e.g. heavy at 1e-3: 0.33 vs 0.30; up to 0.067
  between s = 0.8 and 1.2, heavy at 1e-4: 0.723 vs 0.656). Both qualitative claims hold for every s: leakage is small
  at ε ≥ 1e-2 and approaches the exact-log bound below 1e-4, and heavier typical edges leak more at
  every ε. Caveat: for heavy, "small" at 1e-2 means 6–9% of the possible gain, not zero. Only s was
  varied; degree and connections-per-edge distributions remain TODO-cite placeholders.
- **Memory needed per leakage target** (`experiments/E2/20261201-021649_full/figures/memory_table.md`;
  bits per stored flow = 2m / flows per window, two rotating filters, k = 3): keeping normalized
  ΔAUC below 0.10 needs ε ≥ 8.3e-4 (light), 3.6e-3 (mid), 6.0e-3 (heavy), i.e. at most ≈ 39 / 23 / 19
  bits per flow; below 0.50 needs ε ≥ 4.9e-5 / 9.1e-5 / 2.9e-4, i.e. ≈ 102 / 83 / 56 bits per flow
  with the 64-bit hash. The admitted share of unsolicited traffic equals ε. The IW hash needs a few
  more bits as ε approaches its floor (e.g. 123 vs 102 for light at 0.50) and cannot reach mid's 0.50
  target (9.1e-5 is below its floor 9.4e-5). Here "at most" is the privacy side: more bits per flow
  means lower ε and more leakage.
- **Known issues:**
  - Hybrid check, IW hash only: real scans ~1% above analytic in the Bloom term at moderate ε
    (a second symptom of the shared 32-bit state); ΔAUC impact ≤ 0.0012 (measured).
  - `precision_at_top100_*` in these runs uses one random tie-break and is unreliable when
    many candidates share a prior score (combined ≠ prior even where scores are identical).
    Per-candidate scores were not saved, so it cannot be recomputed; fixed in code for future
    runs (exact expectation under random tie-breaking). Do not use top-100 in any figure.

### Repo conventions for sim/ (decided 2026-11-29)

- Editable config templates in `sim/configs/`; each run freezes a copy into
  `experiments/<exp_id>/<timestamp>_<desc>/` with meta.json (git hash, dirty flag, package
  versions, seed) and results.csv.
- results.csv columns must include every metric in §7 Metrics (three AUCs, ΔAUC, normalized
  ΔAUC, precision/recall at 1% FPR and tie count, precision at top 100, coverage, |C+|, |C−|,
  ε_actual, n per filter, seed).
- `requirements.txt`: numpy, scipy, matplotlib, pyyaml, pytest (scikit-learn only if used in
  the AUC cross-check test). Install in a project venv.

## 8. Remaining fall tasks

1. ~~Build simulator; run E2, E3~~ (done 2026-12-01).
2. Source-by-source citation check (Cynthia).
3. Results chapter drafted 2026-12-01 (`chapters/08_results.tex`); abstract results sentence still TODO.
4. Poster update in Canva (Dec 2–6); printing request Dec 8 noon.
5. Chapters 9–10, acknowledgments, AI-use statement (Dec 8–13).
6. Fresh-eyes reviews: poster Dec 5, report Dec 12. Submit Dec 15.
7. Optional: email OIT Network Switching and Routing to confirm where the eduroam NAT sits (see §4a).

## 9. Related work map (for positioning)

Split/stateful defenses (SmartCookie, conntrack; Klein NDSS'22 is a live side
channel through host stack state, not stored firewall state) · telemetry privacy
(ONTAS, Crypto-PAn, Sonata, PrvTel) · AMQ privacy (Bianchi'12, Sengupta TKDE'18,
Reviriego/Galán TDSC'23 counting BFs, Naor–Yogev'15, Clayton'19, Gerbet DSN'15,
Filić CCS'22, Tirmazi'25) · pan-privacy (Dwork ICS'10; Alaggan PoPETs'18
Pan-Private BLIP is for distinct counting, not membership) · operational precedent
(SPIE, SURFnet DNS Bloom filters). Gap: enforcement state that must stay correct,
after-the-fact compromise, graph-level leakage, ε as both privacy knob and security leak.

## 10. Writing notes for poster and report (decided 2026-12-01)

- **32-bit floor framing.** The floor is not a privacy feature; it only limits how low ε can go.
  A perimeter using the IW hash can never block more than 1 − n/2^32 of unsolicited traffic.
  Because leakage depends on ε alone, the hash changes only which ε are reachable and at what
  memory cost: well above the floor both hashes need essentially the same m; near the floor the
  IW hash needs extra bits to push the Bloom term down; below it, only a wide hash reaches ε at
  all (checked against saved results 2026-12-01). Poster wording: "The prototype hash cannot reach
  ε below ≈ n/2^32; with a wider hash, leakage continues to rise toward the exact-log bound."
- **Where it goes in the report:** Ch. 6 subsection (prototype hash floor, `sec:floor`); Ch. 7
  firewall-states list (sim-only wide-hash state) and ε accounting q + (1 − q)·ε_bloom; Ch. 8
  E2 figure annotation and §8.3.1.
- **Keyed C1 framing.** C1's zero leakage comes from the key, not from the Bloom filter's
  approximation: a keyed exact table would also hide its entries from a C1 attacker. The
  filter's distinctive value is protection that survives key loss (C2), bounded retention and
  small memory. Say this in Ch. 8 and Ch. 9.
- **Headline numbers:** quote only the headline table (§7 Results summary), never earlier
  eyeballed values. Heavy vs light ratio: use raw ΔAUC (≈ 3–5× at ε = 1e-3 and 1e-2).
- **E3 discreteness:** the continuous c* underestimates the 50% point for ε ≤ 1e-4 (3.9 vs 4.8,
  1.2 vs 2.3, 0.4 vs 1.5). An edge used once cannot be confirmed at 1% FPR for any ε ≥ 1e-6 (the
  E3 range; measured minimum 2). Below ε ≈ 3.6e-7 (S·ε ≤ 0.01, so a non-edge matches no port with
  probability ≥ 99%), the threshold drops to t = 0 and one connection suffices. The §6 table's
  "1" at ε = 1e-6 is the continuous approximation.
- **Poster results panel (not started; draft 2026-12-01).** Use the headline table only. Corrected
  lines: busy edges leak first, "heavy leaks 3–5× more than light at ε = 1e-2 and 1e-3 (about 2× at 1e-4)" (not 3–7×,
  and never unqualified: the ratio shrinks as both settings approach the exact-log bound);
  "An edge used once can't be confirmed: across the tested range (ε ≥ 1e-6), it takes ≥ 2
  connections" (not "never confirmable"). Formal register for all panels (decided 2026-12-02).
- **Memory framing (2026-12-02):** a leakage target caps memory (more bits → lower ε → more
  leakage). Poster/report line: "keeping leakage below 10% allows at most 19–39 bits per flow,
  admitting 0.08–0.6% of unsolicited traffic." Report Ch. 8 §8.3 has Tables tab:robust and tab:memory.

