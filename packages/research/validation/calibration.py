#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 11 — does the alert budget transfer to external data?

WHY THIS IS THE DECISIVE EXTERNAL TEST
--------------------------------------
PRAHARÍ selects events by PERCENTILE RANK at TAU = 0.90. That is not a
probability threshold — it is a fixed alert budget: "review the top 10% of
whatever arrives". A budget is invariant to score distribution *by
construction*, so ROC-AUC can look fine while the operating point is useless.

The number an operator actually cares about is the REALISED false-positive rate
at that budget, and it depends entirely on the attack prevalence of the stream.
On a corpus where attacks are rare, a 10% budget is nearly all false positives.
On a corpus where attacks are common, the same budget cannot even hold them all
and recall is capped below 1 no matter how good the detector is.

Both failure modes are reported here, because both are real and neither shows up
in ROC-AUC.

NO TUNING
---------
TAU is frozen. Nothing in this module selects a threshold; it measures the
consequence of the frozen one.
"""

from __future__ import annotations

import numpy as np


def budget_selection(scores: np.ndarray, tau: float) -> np.ndarray:
    """The events PRAHARÍ would review: the top (1 - tau) fraction by rank.

    Ranking is used rather than a raw threshold so this matches production
    behaviour on ANY score distribution, which is the property under test.
    """
    from scipy.stats import rankdata

    pct = rankdata(scores, method="average") / len(scores)
    return pct >= tau


def calibration_transfer(scores: np.ndarray, labels: np.ndarray, tau: float) -> dict:
    """TABLE 11 — requested vs realised operating point at the frozen budget."""
    y = np.asarray(labels).astype(bool)
    sel = budget_selection(np.asarray(scores, dtype=float), tau)
    n = len(y)
    n_pos, n_neg = int(y.sum()), int((~y).sum())

    tp = int((sel & y).sum())
    fp = int((sel & ~y).sum())
    fn = int((~sel & y).sum())
    tn = int((~sel & ~y).sum())

    requested_budget = round(1.0 - tau, 6)
    realised_budget = round(float(sel.mean()), 6)
    # An alert budget implies a false-positive rate only via prevalence.
    requested_fpr = round(requested_budget, 6)
    actual_fpr = round(fp / n_neg, 6) if n_neg else None

    # Ceiling imposed by the budget itself, independent of detector quality.
    recall_ceiling = round(min(1.0, sel.sum() / max(1, n_pos)), 6)

    return {
        "n_events": n, "n_malicious": n_pos, "n_benign": n_neg,
        "prevalence": round(n_pos / n, 6),
        "tau": tau,
        "requested_budget_fraction": requested_budget,
        "realised_budget_fraction": realised_budget,
        "selected_events": int(sel.sum()),
        "true_positives": tp, "false_positives": fp,
        "false_negatives": fn, "true_negatives": tn,
        "requested_fpr": requested_fpr,
        "actual_fpr": actual_fpr,
        "fpr_ratio_actual_over_requested": (
            round(actual_fpr / requested_fpr, 4)
            if actual_fpr is not None and requested_fpr else None),
        "precision_at_budget": round(tp / max(1, tp + fp), 6),
        "recall_at_budget": round(tp / max(1, n_pos), 6),
        "recall_ceiling_from_budget": recall_ceiling,
        "budget_too_small_for_prevalence": bool(n_pos > sel.sum()),
        "interpretation": _read(n_pos, int(sel.sum()), n),
    }


def _read(n_pos: int, n_selected: int, n: int) -> str:
    prev = n_pos / max(1, n)
    if n_pos > n_selected:
        return ("the alert budget is SMALLER than the number of malicious events, "
                "so recall is capped below 1 regardless of detector quality")
    if prev < 0.02:
        return ("attacks are rare relative to the budget, so most reviewed events "
                "are false positives by construction")
    return "budget and prevalence are of comparable scale"


def ranking_quality(scores: np.ndarray, labels: np.ndarray) -> dict:
    """ROC-AUC and PR-AUC — reported ALONGSIDE the operating point, never instead.

    A detector can rank well and still be unusable at a fixed budget, which is
    precisely what the calibration table exists to expose.
    """
    from sklearn.metrics import average_precision_score, roc_auc_score

    y = np.asarray(labels).astype(int)
    s = np.asarray(scores, dtype=float)
    if len(set(y.tolist())) < 2:
        return {"roc_auc": None, "pr_auc": None, "baseline_pr": None,
                "note": "single-class label column; AUC undefined"}
    return {
        "roc_auc": round(float(roc_auc_score(y, s)), 6),
        "pr_auc": round(float(average_precision_score(y, s)), 6),
        "baseline_pr": round(float(y.mean()), 6),
        "note": "PR-AUC must be read against baseline_pr (the prevalence)",
    }


def prevalence_sweep(scores: np.ndarray, labels: np.ndarray, tau: float,
                     rates=(0.01, 0.05, 0.10, 0.25), seed: int = 42) -> dict:
    """TABLE 9 — declared, hashed rebalancing. Original result is always kept.

    Rebalancing DOWN-SAMPLES the majority class only; it never relabels an event
    and never duplicates one, so every retained row is a genuine observation.
    """
    y = np.asarray(labels).astype(bool)
    s = np.asarray(scores, dtype=float)
    rng = np.random.default_rng(seed)
    pos_idx = np.flatnonzero(y)
    neg_idx = np.flatnonzero(~y)
    out = {"original": calibration_transfer(s, y, tau)}
    for r in rates:
        # keep all of the minority side, subsample the other to hit rate r
        if len(pos_idx) / len(y) > r:
            n_pos = int(round(r * len(neg_idx) / (1 - r)))
            if n_pos < 1 or n_pos > len(pos_idx):
                out[f"{r:g}"] = {"available": False,
                                 "reason": "cannot reach rate without duplication"}
                continue
            keep = np.concatenate([rng.choice(pos_idx, n_pos, replace=False), neg_idx])
        else:
            n_neg = int(round(len(pos_idx) * (1 - r) / r))
            if n_neg < 1 or n_neg > len(neg_idx):
                out[f"{r:g}"] = {"available": False,
                                 "reason": "cannot reach rate without duplication"}
                continue
            keep = np.concatenate([pos_idx, rng.choice(neg_idx, n_neg, replace=False)])
        keep.sort()
        d = calibration_transfer(s[keep], y[keep], tau)
        d["target_rate"] = r
        d["seed"] = seed
        d["available"] = True
        out[f"{r:g}"] = d
    return out


def mask_events(n: int, fraction: float, seed: int) -> np.ndarray:
    """Deterministic, LABEL-INDEPENDENT masking (§M).

    Uniform over all events. A test asserts the malicious mask rate matches the
    overall rate in expectation — masking malicious events preferentially would
    manufacture the degradation being measured.
    """
    if not 0.0 <= fraction < 1.0:
        raise ValueError("fraction must be in [0, 1)")
    rng = np.random.default_rng(seed)
    return rng.random(n) >= fraction        # True = visible


def masking_curve(scores: np.ndarray, labels: np.ndarray, tau: float,
                  fractions=(0.05, 0.10, 0.25, 0.50),
                  seeds=(42, 1, 7, 13, 2024)) -> dict:
    """TABLE 10 — degradation under telemetry loss. mean / SD / range, never best."""
    y = np.asarray(labels).astype(bool)
    s = np.asarray(scores, dtype=float)
    out = {}
    for f in fractions:
        recs, precs, mal_rates = [], [], []
        for seed in seeds:
            vis = mask_events(len(y), f, seed)
            if not vis.any():
                continue
            d = calibration_transfer(s[vis], y[vis], tau)
            # recall is measured against the FULL malicious population: a hidden
            # malicious event is genuinely missed, not excused
            recs.append(d["true_positives"] / max(1, int(y.sum())))
            precs.append(d["precision_at_budget"])
            mal_rates.append(float((~vis & y).sum()) / max(1, int(y.sum())))
        out[f"{f:g}"] = {
            "mask_fraction": f, "seeds": list(seeds),
            "recall_mean": round(float(np.mean(recs)), 6),
            "recall_sd": round(float(np.std(recs)), 6),
            "recall_min": round(float(np.min(recs)), 6),
            "recall_max": round(float(np.max(recs)), 6),
            "precision_mean": round(float(np.mean(precs)), 6),
            "precision_sd": round(float(np.std(precs)), 6),
            "malicious_masked_rate_mean": round(float(np.mean(mal_rates)), 6),
        }
    return out
