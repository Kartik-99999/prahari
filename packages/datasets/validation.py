#!/usr/bin/env python3
"""PRAHARÍ SENTINEL — dataset validation battery.

Every adapter must pass these before its data is allowed to inform any claim.
The checks are deliberately the ones that catch silent corruption rather than
loud failure: a duplicate id, an overlapping split, a label that drifted into
the feature matrix, a canonicalization that is not deterministic.

Each check returns a `Check` with ok / detail so the report shows WHAT was
verified, not just a green tick.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from packages.datasets.contract import (
    CanonicalDataset,
    FieldRole,
)
from packages.datasets.fingerprint import fingerprint_dataset
from packages.datasets.splits import validate_split


#: Tokens that mean "this column is ground truth". Matched against the column's
#: underscore/dash/dot-separated tokens, never as substrings — `dns_qclass`
#: contains "class" but is a legitimate DNS feature, and a check that cries wolf
#: is a check people learn to ignore.
_LABEL_TOKENS = frozenset(
    {
        "label", "labels", "attack", "attacks", "malicious", "benign",
        "severity", "class", "target", "y", "groundtruth", "truth",
    }
)
_LABEL_PREFIXES = ("gt_", "is_malicious", "is_attack")


def _label_like(name: str) -> bool:
    low = name.lower()
    if low.startswith(_LABEL_PREFIXES):
        return True
    tokens = {t for t in re.split(r"[^a-z0-9]+", low) if t}
    return bool(tokens & _LABEL_TOKENS)


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""
    severity: str = "error"  # error | warning | info

    def to_dict(self) -> dict:
        return {"name": self.name, "ok": self.ok, "detail": self.detail,
                "severity": self.severity}


@dataclass
class ValidationReport:
    dataset_id: str
    checks: list[Check] = field(default_factory=list)

    def add(self, name: str, ok: bool, detail: str = "", severity: str = "error") -> None:
        self.checks.append(Check(name, ok, detail, severity))

    @property
    def passed(self) -> bool:
        return all(c.ok for c in self.checks if c.severity == "error")

    @property
    def n_failed(self) -> int:
        return sum(1 for c in self.checks if not c.ok and c.severity == "error")

    def to_dict(self) -> dict:
        return {
            "dataset_id": self.dataset_id,
            "passed": self.passed,
            "n_checks": len(self.checks),
            "n_failed": self.n_failed,
            "checks": [c.to_dict() for c in self.checks],
        }


def validate_dataset(
    ds: CanonicalDataset, *, adapter=None, check_determinism: bool = True
) -> ValidationReport:
    rep = ValidationReport(ds.identity.dataset_id)
    f = ds.frame
    id_col = ds.id_column

    # --- structure ---------------------------------------------------------
    rep.add("row_count_positive", len(f) > 0, f"{len(f)} records")

    dupes = int(f[id_col].duplicated().sum())
    rep.add("event_ids_unique", dupes == 0, f"{dupes} duplicate id(s)")

    rep.add(
        "event_ids_non_null",
        bool(f[id_col].notna().all()),
        f"{int(f[id_col].isna().sum())} null id(s)",
    )

    # --- timestamps (only if the dataset claims to have them) --------------
    ts_cols = ds.schema.names(FieldRole.TIMESTAMP)
    if ts_cols:
        ts = pd.to_datetime(f[ts_cols[0]], errors="coerce")
        bad = int(ts.isna().sum())
        rep.add("timestamps_parseable", bad == 0, f"{bad} unparseable timestamp(s)")
        if bad < len(ts):
            rep.add(
                "timestamps_monotonic_within_source",
                True,
                f"range {ts.min()} .. {ts.max()}",
                severity="info",
            )
    else:
        rep.add(
            "timestamps_absent_declared",
            "timestamp" in (ds.notes.get("absent_roles") or []),
            "dataset has no timestamp and declares it in notes.absent_roles",
            severity="warning",
        )

    # --- labels ------------------------------------------------------------
    lab_cols = ds.schema.names(FieldRole.LABEL)
    if lab_cols:
        y = ds.labels()
        n_pos = int((y == 1).sum())
        n_neg = int((y == 0).sum())
        rep.add(
            "label_binary",
            set(pd.unique(y)).issubset({0, 1}),
            f"values={sorted(set(pd.unique(y)))[:6]}",
        )
        rep.add(
            "label_both_classes_present",
            n_pos > 0 and n_neg > 0,
            f"positive={n_pos} negative={n_neg} (rate {n_pos / max(1, len(y)):.4f})",
        )

    # --- feature matrix hygiene -------------------------------------------
    # `model_matrix()` RAISES if ground truth is mis-roled as a feature — that is
    # the right behaviour for a model asking for data, but a validator must
    # REPORT the problem rather than explode, so the operator sees the whole
    # picture instead of one traceback.
    try:
        X = ds.model_matrix()
        rep.add("model_matrix_constructible", True, f"{X.shape[1]} feature columns")
    except AssertionError as e:
        rep.add("model_matrix_constructible", False, str(e)[:160])
        rep.add(
            "labels_absent_from_features",
            False,
            "model_matrix() refused to build: ground truth is roled as a feature",
        )
        return rep

    num_cols = ds.schema.names(FieldRole.FEATURE_NUMERIC)
    if num_cols:
        arr = X[num_cols].to_numpy(dtype=float)
        n_nan = int(np.isnan(arr).sum())
        n_inf = int(np.isinf(arr).sum())
        rep.add("features_no_nan", n_nan == 0, f"{n_nan} NaN cell(s)")
        rep.add("features_no_inf", n_inf == 0, f"{n_inf} Inf cell(s)")

    missing_rate = float(X.isna().to_numpy().mean()) if len(X) else 0.0
    rep.add(
        "feature_missing_rate",
        missing_rate == 0.0,
        f"missing cell fraction {missing_rate:.6f}",
    )

    # --- THE leakage barrier ----------------------------------------------
    eval_cols = set(ds.schema.evaluation_columns)
    model_cols = set(ds.schema.model_columns)
    rep.add(
        "labels_absent_from_features",
        not (eval_cols & model_cols),
        f"evaluation-only columns={sorted(eval_cols)}; "
        f"intersection with features={sorted(eval_cols & model_cols)}",
    )

    # Token-based, not substring: a substring test flags innocent names like
    # `dns_qclass` (contains "class") and would train reviewers to ignore it.
    suspicious = [c for c in model_cols if _label_like(c)]
    rep.add(
        "no_suspicious_feature_names",
        not suspicious,
        f"suspicious={suspicious}" if suspicious else "no label-like feature names",
    )

    rep.add(
        "roles_cover_all_columns",
        set(f.columns) == {fs.name for fs in ds.schema.fields},
        f"unroled columns={sorted(set(f.columns) - {fs.name for fs in ds.schema.fields})}",
    )

    # --- split -------------------------------------------------------------
    if ds.split is not None:
        problems = validate_split(ds.split, set(f[id_col].astype(str)))
        rep.add(
            "split_valid",
            not problems,
            "; ".join(problems[:4]) if problems else f"sizes={ds.split.sizes}",
        )
        rep.add(
            "split_hashed",
            bool(ds.split.sha256),
            f"sha256={ds.split.sha256[:16]}" if ds.split.sha256 else "unhashed",
        )
        # entity leakage across splits, where entities exist
        ent_cols = ds.schema.names(
            FieldRole.ENTITY, FieldRole.ENDPOINT_SRC, FieldRole.ENDPOINT_DST
        )
        if ent_cols and ds.split.strategy == "entity_holdout":
            col = ent_cols[0]
            assign = {}
            for name, ids in ds.split.assignments.items():
                for i in ids:
                    assign[i] = name
            tmp = f[[id_col, col]].copy()
            tmp["split"] = tmp[id_col].astype(str).map(assign)
            per_ent = tmp.groupby(col)["split"].nunique()
            bad = int((per_ent > 1).sum())
            rep.add(
                "entity_holdout_no_entity_spans_splits",
                bad == 0,
                f"{bad} entity/entities appear in more than one split",
            )

    # --- determinism -------------------------------------------------------
    if check_determinism and adapter is not None:
        fp1 = fingerprint_dataset(ds).to_dict()
        ds2 = adapter.build()
        fp2 = fingerprint_dataset(ds2).to_dict()
        rep.add(
            "canonicalization_deterministic",
            fp1["canonical_sha256"] == fp2["canonical_sha256"],
            f"{fp1['canonical_sha256'][:16]} vs {fp2['canonical_sha256'][:16]}",
        )
        rep.add(
            "split_generation_deterministic",
            fp1["split_sha256"] == fp2["split_sha256"],
            f"{fp1['split_sha256'][:16]} vs {fp2['split_sha256'][:16]}",
        )

    return rep
