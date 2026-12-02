"""Edge-reconstruction metrics, exactly as defined in docs/THESIS_CONTEXT.md S7 "Metrics".

Scores may contain +-inf (exact log, or zero matches under the c = 1 alternative).
"""
from __future__ import annotations

import numpy as np
from scipy.stats import rankdata


def auc(scores: np.ndarray, label: np.ndarray) -> float:
    """P(score(edge) > score(non-edge)), ties count 1/2. Mann-Whitney U with mid-ranks
    (identical to sklearn.metrics.roc_auc_score; tests/test_metrics.py checks this).
    +-inf ties are mid-ranked like any other tie."""
    scores = np.asarray(scores, dtype=float)
    label = np.asarray(label, dtype=bool)
    if np.isnan(scores).any():
        raise ValueError("NaN score")
    n_pos, n_neg = int(label.sum()), int((~label).sum())
    if n_pos == 0 or n_neg == 0:
        return float("nan")
    r = rankdata(scores, method="average")
    return float((r[label].sum() - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg))


def at_fpr(scores: np.ndarray, label: np.ndarray, fpr: float = 0.01) -> dict:
    """Threshold = (1 - fpr) quantile of non-edge scores (inverted-CDF, no interpolation, so
    +-inf is safe); flag candidates strictly ABOVE it. Achieved FPR can be < fpr when scores
    tie at the threshold; tie counts are recorded."""
    scores = np.asarray(scores, dtype=float)
    label = np.asarray(label, dtype=bool)
    neg = scores[~label]
    thr = float(np.quantile(neg, 1.0 - fpr, method="inverted_cdf"))
    flag = scores > thr
    tp, fp = int((flag & label).sum()), int((flag & ~label).sum())
    n_pos = int(label.sum())
    tie = scores == thr
    return {
        "precision": tp / (tp + fp) if tp + fp else float("nan"),
        "recall": tp / n_pos if n_pos else float("nan"),
        "achieved_fpr": fp / len(neg),
        "threshold": thr,
        "ties_pos": int((tie & label).sum()),
        "ties_neg": int((tie & ~label).sum()),
    }


def precision_at_top(scores: np.ndarray, label: np.ndarray, top: int,
                     rng: np.random.Generator | None = None) -> float:
    """EXPECTED fraction of true edges among the `top` highest-scoring candidates under
    uniformly random tie-breaking, computed exactly (no sampling): positives strictly above
    the cutoff score, plus the needed number of slots times the positive share of the tied
    block at the cutoff. (Changed 2026-12-01: the earlier version sampled one random
    tie-break, which dominated the result when many candidates share a prior score.)
    `rng` is accepted for backward compatibility and ignored."""
    scores = np.asarray(scores, dtype=float)
    label = np.asarray(label, dtype=bool)
    top = min(int(top), len(scores))
    if top == 0:
        return float("nan")
    v = np.sort(scores)[::-1][top - 1]           # cutoff score
    above = scores > v
    tie = scores == v
    need = top - int(above.sum())
    exp_pos = float((above & label).sum()) + need * float((tie & label).sum()) / float(tie.sum())
    return exp_pos / top


def edge_metrics(prior_s, state_s, comb_s, label, n_true_edges: int,
                 rng: np.random.Generator, fpr: float = 0.01, top: int = 100) -> dict:
    a_prior, a_state, a_comb = auc(prior_s, label), auc(state_s, label), auc(comb_s, label)
    d = a_comb - a_prior
    n_pos = int(np.sum(label))
    out = {
        "n_pos": n_pos,
        "n_neg": int(len(label) - n_pos),
        "coverage": n_pos / n_true_edges if n_true_edges else float("nan"),
        "auc_prior": a_prior,
        "auc_state": a_state,
        "auc_combined": a_comb,
        "delta_auc": d,
        "delta_auc_norm": d / (1.0 - a_prior) if a_prior < 1.0 else float("nan"),
    }
    for name, s in (("combined", comb_s), ("prior", prior_s)):
        r = at_fpr(s, label, fpr)
        out[f"precision_at_fpr1_{name}"] = r["precision"]
        out[f"recall_at_fpr1_{name}"] = r["recall"]
        out[f"achieved_fpr_{name}"] = r["achieved_fpr"]
        out[f"fpr1_ties_pos_{name}"] = r["ties_pos"]
        out[f"fpr1_ties_neg_{name}"] = r["ties_neg"]
        out[f"precision_at_top{top}_{name}"] = precision_at_top(s, label, top, rng)
    return out
