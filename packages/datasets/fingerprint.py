#!/usr/bin/env python3
"""PRAHARÍ SENTINEL — content-addressed dataset fingerprinting.

Four independent hashes, deliberately layered so a difference localises the
CAUSE rather than just signalling "something changed":

  raw_sha256             the downloaded bytes            -> source data changed
  canonical_sha256       the normalized frame            -> adapter changed
  split_sha256           the materialized partition      -> split changed
  feature_schema_sha256  column names + roles + dtypes   -> schema changed

If raw matches but canonical differs, the ADAPTER drifted — the model did not
get worse, the preprocessing changed. That distinction is the whole point.

Canonical hashing must be stable across pandas versions and row order, so we
serialize deterministically ourselves rather than trusting `pd.util.hash_pandas_object`
defaults: values are rendered with fixed float formatting, columns are emitted in
schema order, and rows are ordered by the dataset's event id.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd

#: Bumping this invalidates every canonical hash on purpose — it means the
#: hashing convention itself changed, which is not the same as adapter drift.
HASH_CONVENTION_VERSION = "1"

_FLOAT_FMT = "{:.12g}"


def sha256_file(path: Path, *, chunk: int = 1 << 20) -> str | None:
    p = Path(path)
    if not p.exists() or p.is_dir():
        return None
    h = hashlib.sha256()
    with p.open("rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_json(obj) -> str:
    """Hash a JSON-serializable object with stable key ordering."""
    return sha256_bytes(
        json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()
    )


def _render(v) -> str:
    """Deterministic scalar rendering, stable across pandas/numpy versions."""
    if v is None:
        return "\x00"
    if isinstance(v, float) or isinstance(v, np.floating):
        f = float(v)
        if np.isnan(f):
            return "\x00nan"
        if np.isinf(f):
            return "\x00inf" if f > 0 else "\x00-inf"
        # normalise -0.0 to 0.0 so a sign flip on zero is not spurious drift
        if f == 0.0:
            f = 0.0
        return _FLOAT_FMT.format(f)
    if isinstance(v, (bool, np.bool_)):
        return "1" if v else "0"
    if isinstance(v, (int, np.integer)):
        return str(int(v))
    if isinstance(v, pd.Timestamp):
        return v.isoformat()
    return str(v)


def hash_frame(
    df: pd.DataFrame,
    *,
    columns: list[str] | None = None,
    order_by: str | None = None,
) -> str:
    """Deterministic content hash of a dataframe.

    Row order is normalised by `order_by` when given, so a reordering that does
    not change content does not register as drift. Column order follows
    `columns` (schema order) rather than frame order.
    """
    cols = list(columns) if columns is not None else list(df.columns)
    work = df
    if order_by is not None and order_by in work.columns:
        work = work.sort_values(order_by, kind="mergesort")

    h = hashlib.sha256()
    h.update(f"v{HASH_CONVENTION_VERSION}\n".encode())
    h.update(("\x1f".join(cols) + "\x1e").encode())

    # column-major, chunked: avoids materialising a giant string for big frames
    for c in cols:
        h.update(f"\x1d{c}\x1d".encode())
        if c not in work.columns:
            h.update(b"\x00missing")
            continue
        series = work[c]
        # fast path for plain numeric columns
        if pd.api.types.is_float_dtype(series):
            arr = series.to_numpy(dtype=float, copy=False)
            for i in range(0, len(arr), 65536):
                h.update(
                    "\x1f".join(_render(x) for x in arr[i : i + 65536]).encode()
                )
        else:
            vals = series.tolist()
            for i in range(0, len(vals), 65536):
                h.update(
                    "\x1f".join(_render(x) for x in vals[i : i + 65536]).encode()
                )
    return h.hexdigest()


def hash_schema(schema) -> str:
    """Hash column names + roles + dtypes (NOT descriptions)."""
    payload = [
        {"name": f.name, "role": f.role.value, "dtype": f.dtype}
        for f in schema.fields
    ]
    return sha256_json({"schema_version": schema.schema_version, "fields": payload})


def hash_split(split) -> str:
    """Hash the actual partition membership, order-insensitive within a split."""
    payload = {
        "dataset_id": split.dataset_id,
        "strategy": split.strategy,
        "seed": split.seed,
        "config": split.config,
        "assignments": {k: sorted(v) for k, v in split.assignments.items()},
    }
    return sha256_json(payload)


def fingerprint_dataset(ds) -> "object":
    """Build the full DatasetFingerprint for a CanonicalDataset."""
    from packages.datasets.contract import DatasetFingerprint

    raw = {
        a.logical_name: (a.sha256 or sha256_file(a.path) or "")
        for a in ds.raw_artifacts
    }
    id_col = ds.id_column
    canonical = hash_frame(
        ds.frame,
        columns=[f.name for f in ds.schema.fields if f.name in ds.frame.columns],
        order_by=id_col,
    )
    return DatasetFingerprint(
        dataset_id=ds.identity.dataset_id,
        adapter_version=ds.identity.adapter_version,
        schema_version=ds.identity.schema_version,
        raw_sha256=raw,
        canonical_sha256=canonical,
        split_sha256=(ds.split.sha256 if ds.split else ""),
        feature_schema_sha256=hash_schema(ds.schema),
        n_records=int(len(ds.frame)),
    )


def compare_fingerprints(expected: dict, observed: dict) -> tuple[str, str]:
    """Localise a difference to a layer. Returns (status, human explanation).

    Order matters: check raw first, then schema, then canonical, then split —
    the earliest mismatch is the cause; later ones are consequences.
    """
    from packages.datasets.contract import DatasetStatus

    if not expected:
        return DatasetStatus.AVAILABLE_MATCHED.value, "no expectation recorded (first run)"

    exp_raw = expected.get("raw_sha256") or {}
    obs_raw = observed.get("raw_sha256") or {}
    for name, exp in exp_raw.items():
        obs = obs_raw.get(name)
        if obs is None:
            return DatasetStatus.MISSING.value, f"raw artifact '{name}' absent"
        if exp and obs != exp:
            return (
                DatasetStatus.RAW_HASH_MISMATCH.value,
                f"raw artifact '{name}' hash changed ({exp[:12]} -> {obs[:12]}): "
                "the SOURCE DATA differs, not the code",
            )

    if expected.get("adapter_version") != observed.get("adapter_version"):
        return (
            DatasetStatus.ADAPTER_DRIFT.value,
            f"adapter version {expected.get('adapter_version')} -> "
            f"{observed.get('adapter_version')}: preprocessing changed, not the model",
        )

    if expected.get("feature_schema_sha256") != observed.get("feature_schema_sha256"):
        return (
            DatasetStatus.ADAPTER_DRIFT.value,
            "feature schema hash changed (columns/roles/dtypes): "
            "preprocessing changed, not the model",
        )

    if expected.get("canonical_sha256") != observed.get("canonical_sha256"):
        return (
            DatasetStatus.ADAPTER_DRIFT.value,
            "same raw bytes but different canonical form: the ADAPTER drifted; "
            "any metric change is preprocessing, not model performance",
        )

    if expected.get("split_sha256") != observed.get("split_sha256"):
        return (
            DatasetStatus.SPLIT_DRIFT.value,
            "same canonical data but different train/val/test partition: "
            "metric comparisons across this boundary are invalid",
        )

    return DatasetStatus.AVAILABLE_MATCHED.value, "raw, adapter, schema and split all match"
