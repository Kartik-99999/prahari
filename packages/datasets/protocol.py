#!/usr/bin/env python3
"""PRAHARÍ SENTINEL — the frozen unsupervised benchmark protocol.

The scoring core of `services/ueba/benchmark.py`, lifted verbatim but now
consuming a `CanonicalDataset` + `SplitManifest` instead of a CSV path. Same
transform, same detectors, same seeds, same validation-chosen thresholds.

  fit      RobustScaler + IForest(200, seed) + ECOD + COPOD on signed-log1p of
           the TRAIN-BENIGN slice only
  calibrate per-detector z-score using that detector's train-benign scores
  select   retain detectors with VALIDATION ROC > 0.5 (labels from validation,
           never test); degenerate guard keeps the best member
  threshold quantile of VALIDATION-BENIGN ensemble scores at the FPR budget
  report   ROC-AUC / PR-AUC / detection rate on the disjoint TEST split

Nothing here is tunable by callers: that is the point. Phase 1 reproduces, it
does not optimise. The only inputs are the dataset and the split.
"""

from __future__ import annotations

import numpy as np
from pyod.models.copod import COPOD
from pyod.models.ecod import ECOD
from pyod.models.iforest import IForest
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.preprocessing import RobustScaler

SEED = 42
FPR_BUDGETS = (0.01, 0.05, 0.10)


def _signed_log1p(X: np.ndarray) -> np.ndarray:
    return np.sign(X) * np.log1p(np.abs(X))


def _build_scorer(Xtr_benign: np.ndarray, Xval: np.ndarray, yval: np.ndarray, seed: int):
    scaler = RobustScaler().fit(_signed_log1p(Xtr_benign))

    def _z(X: np.ndarray) -> np.ndarray:
        return np.clip(scaler.transform(_signed_log1p(X)), -1e6, 1e6)

    Ztr = _z(Xtr_benign)
    models = {
        "IForest": IForest(n_estimators=200, random_state=seed).fit(Ztr),
        "ECOD": ECOD().fit(Ztr),
        "COPOD": COPOD().fit(Ztr),
    }
    stats, val_roc, retained = {}, {}, []
    Zval = _z(Xval)
    for name, m in models.items():
        sc = m.decision_scores_
        stats[name] = (sc.mean(), sc.std() + 1e-9)
        roc = float(roc_auc_score(yval, m.decision_function(Zval)))
        val_roc[name] = round(roc, 4)
        if roc > 0.5:
            retained.append(name)
    if not retained:
        retained = [max(val_roc, key=val_roc.get)]

    def scorer(X: np.ndarray) -> np.ndarray:
        Zx = _z(X)
        zs = []
        for name in retained:
            mu, sd = stats[name]
            zs.append((models[name].decision_function(Zx) - mu) / sd)
        return np.mean(zs, axis=0)

    return scorer, {"per_model_val_roc": val_roc, "detectors_retained": retained}


def run_unsupervised_benchmark(ds, split, *, seed: int = SEED) -> dict:
    """Run the frozen protocol over a canonical dataset + materialized split."""
    frame = ds.frame
    id_col = ds.id_column
    pos = {rid: i for i, rid in enumerate(frame[id_col].astype(str))}

    def rows(name: str) -> np.ndarray:
        return np.array([pos[r] for r in split.index_of(name) if r in pos], dtype=int)

    itr, ival, ite = rows("train"), rows("val"), rows("test")

    X = ds.model_matrix().to_numpy(dtype=float)  # leakage barrier enforced here
    y = ds.labels().to_numpy().astype(int)

    Xtr, ytr = X[itr], y[itr]
    Xval, yval = X[ival], y[ival]
    Xte, yte = X[ite], y[ite]

    scorer, sel = _build_scorer(Xtr[ytr == 0], Xval, yval, seed)
    sval, ste = scorer(Xval), scorer(Xte)

    sweep = {}
    for tf in FPR_BUDGETS:
        thr = float(np.quantile(sval[yval == 0], 1.0 - tf))
        pred = ste >= thr
        tp = int(np.sum(pred & (yte == 1)))
        fp = int(np.sum(pred & (yte == 0)))
        fn = int(np.sum(~pred & (yte == 1)))
        tn = int(np.sum(~pred & (yte == 0)))
        sweep[f"{int(tf * 100)}pct"] = {
            "detection_rate": round(tp / (tp + fn) if (tp + fn) else 0.0, 4),
            "actual_fpr": round(fp / (fp + tn) if (fp + tn) else 0.0, 4),
            "precision": round(tp / (tp + fp) if (tp + fp) else 0.0, 4),
        }

    return {
        "dataset_id": ds.identity.dataset_id,
        "n_features": int(X.shape[1]),
        "n_train_benign_fit": int(np.sum(ytr == 0)),
        "n_val": int(len(ival)),
        "n_test": int(len(ite)),
        "test_attack_ratio": round(float(np.mean(yte)), 4),
        "roc_auc": round(float(roc_auc_score(yte, ste)), 4),
        "pr_auc": round(float(average_precision_score(yte, ste)), 4),
        "detection_rate_at_1pct_fpr": sweep["1pct"]["detection_rate"],
        "detection_fpr_sweep": sweep,
        "threshold_source": "validation",
        **sel,
    }
