#!/usr/bin/env python3
"""PRAHARÍ SENTINEL — dataset-agnostic temporal windows.

Turns a `CanonicalDataset` + `SplitManifest` into ordered temporal windows that
any sequence model can consume, with the same content-addressing discipline the
rest of SENTINEL uses: the same canonical data + the same window config must
produce the same window hash.

DESIGN: windows are stored as INDEX arrays, never materialized tensors. A
172k-row HAI training slice at L=32 over 57 features would be 1.26 GB if
materialized; as an int64 array of target positions it is 1.4 MB, and batches
are gathered on demand. That is what makes the sequence-length sweep affordable.

A window is defined by its TARGET row t:

    inputs  = rows [t - L, ..., t - 1]      (context_length = L)
    target  = row t

so a window never contains its own target — next-step prediction cannot cheat
by copying. For the non-temporal control (L=0) the input is row t itself and the
objective is reconstruction.

BOUNDARIES: windows never cross a group boundary (for HAI, a capture file).
Splicing two separate captures into one sequence would invent temporal
continuity that does not exist — the same principle as never fabricating a
timestamp.

Ground truth is not consulted anywhere in this module. Labels are attached only
at evaluation time, by target row, through `WindowSet.labels_for`.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
import pandas as pd

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.datasets.contract import (  # noqa: E402
    CanonicalDataset,
    FieldRole,
    SplitManifest,
)
from packages.datasets.fingerprint import sha256_json  # noqa: E402

#: bump if the window CONSTRUCTION convention changes (not the config)
WINDOW_CONVENTION_VERSION = "1"


@dataclass(frozen=True)
class WindowSpec:
    """Everything that determines the windows, and therefore the window hash."""

    dataset_id: str
    canonical_sha256: str
    split_sha256: str
    group_key: str                 # column whose boundaries windows never cross
    context_length: int            # L; 0 == non-temporal (reconstruct row t)
    stride: int
    feature_columns: tuple[str, ...]
    feature_schema_sha256: str
    objective: str                 # next_step | reconstruct
    padding: str = "none"          # 'none' == drop incomplete windows (no synthetic rows)
    convention: str = WINDOW_CONVENTION_VERSION

    def to_dict(self) -> dict:
        return {
            "dataset_id": self.dataset_id,
            "canonical_sha256": self.canonical_sha256,
            "split_sha256": self.split_sha256,
            "group_key": self.group_key,
            "context_length": self.context_length,
            "stride": self.stride,
            "n_features": len(self.feature_columns),
            "feature_columns": list(self.feature_columns),
            "feature_schema_sha256": self.feature_schema_sha256,
            "objective": self.objective,
            "padding": self.padding,
            "convention": self.convention,
        }


@dataclass
class WindowSet:
    """Windows for one canonical dataset, indexed per split.

    `targets[split]` holds the row POSITIONS (into `matrix`) of each window's
    target row. Inputs are recovered by `gather()`.
    """

    spec: WindowSpec
    matrix: np.ndarray                       # (n_rows, n_features) scaled features
    row_ids: np.ndarray                      # (n_rows,) canonical event ids
    targets: dict[str, np.ndarray] = field(default_factory=dict)
    sha256: str = ""
    stats: dict = field(default_factory=dict)

    # -- materialization ----------------------------------------------------
    def gather(self, positions: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """(inputs, targets) for the given target row positions.

        inputs  (B, L, F)  for a temporal spec
        inputs  (B, F)     for the non-temporal control (L == 0)
        target  (B, F)
        """
        pos = np.asarray(positions, dtype=np.int64)
        y = self.matrix[pos]
        if self.spec.context_length == 0:
            return y.copy(), y
        offsets = np.arange(self.spec.context_length, 0, -1, dtype=np.int64)
        idx = pos[:, None] - offsets[None, :]
        return self.matrix[idx], y

    def n_windows(self, split: str) -> int:
        return int(len(self.targets.get(split, ())))

    def labels_for(self, ds: CanonicalDataset, split: str) -> np.ndarray:
        """Ground truth for each window's TARGET row. Evaluation only."""
        lab = ds.schema.names(FieldRole.LABEL)
        if not lab:
            raise KeyError(f"{ds.identity.dataset_id} has no label column")
        y = ds.frame[lab[0]].to_numpy()
        return y[self.targets[split]].astype(int)

    def target_ids(self, split: str) -> np.ndarray:
        return self.row_ids[self.targets[split]]

    def to_dict(self) -> dict:
        return {
            "spec": self.spec.to_dict(),
            "sha256": self.sha256,
            "sizes": {k: int(len(v)) for k, v in self.targets.items()},
            "stats": self.stats,
        }


def _hash_windows(spec: WindowSpec, targets: dict[str, np.ndarray], row_ids: np.ndarray) -> str:
    """Content hash over the spec AND the actual window membership.

    Hashing the target ROW IDS (not positions) means a reordering of the
    canonical frame cannot silently produce 'the same' windows.
    """
    payload = {
        "spec": spec.to_dict(),
        "targets": {
            k: [str(x) for x in row_ids[v]] for k, v in sorted(targets.items())
        },
    }
    return sha256_json(payload)


def build_windows(
    ds: CanonicalDataset,
    split: SplitManifest,
    *,
    context_length: int,
    stride: int = 1,
    group_key: str | None = None,
    objective: str = "next_step",
    feature_columns: list[str] | None = None,
    matrix: np.ndarray | None = None,
) -> WindowSet:
    """Deterministically build windows for every split partition.

    `matrix` lets a caller pass an already-scaled feature matrix (scaler fit on
    TRAIN only). If omitted, the raw canonical features are used unscaled —
    acceptable for structural tests, never for a real experiment.
    """
    if objective not in ("next_step", "reconstruct"):
        raise ValueError(f"unknown objective {objective!r}")
    if context_length == 0 and objective != "reconstruct":
        raise ValueError("context_length=0 requires objective='reconstruct'")
    if context_length > 0 and objective != "next_step":
        raise ValueError("context_length>0 requires objective='next_step'")
    if stride < 1:
        raise ValueError("stride must be >= 1")

    frame = ds.frame
    id_col = ds.id_column
    cols = list(feature_columns) if feature_columns else ds.schema.model_columns

    # leakage barrier: the feature set must be model-consumable
    forbidden = set(ds.schema.evaluation_columns)
    if forbidden.intersection(cols):
        raise AssertionError(
            f"evaluation-only columns requested as window features: "
            f"{sorted(forbidden.intersection(cols))}"
        )
    from services.ueba.features import assert_no_leakage

    assert_no_leakage(cols)

    X = matrix if matrix is not None else frame[cols].to_numpy(dtype=np.float32)
    if X.shape[0] != len(frame):
        raise ValueError("matrix rows do not match the canonical frame")

    row_ids = frame[id_col].astype(str).to_numpy()
    pos_of = {rid: i for i, rid in enumerate(row_ids)}

    # group boundaries: windows never span two groups
    if group_key is None:
        ts_cols = ds.schema.names(FieldRole.TIMESTAMP)
        group_key = "source_file" if "source_file" in frame.columns else (
            ts_cols[0] if ts_cols else id_col
        )
    groups = frame[group_key].astype(str).to_numpy()

    ts_cols = ds.schema.names(FieldRole.TIMESTAMP)
    ts = pd.to_datetime(frame[ts_cols[0]]).to_numpy() if ts_cols else None

    targets: dict[str, np.ndarray] = {}
    stats: dict[str, dict] = {}
    for name, ids in split.assignments.items():
        member_pos = np.array(
            sorted(pos_of[i] for i in ids if i in pos_of), dtype=np.int64
        )
        if member_pos.size == 0:
            targets[name] = member_pos
            stats[name] = {"n_rows": 0, "n_windows": 0}
            continue

        keep: list[np.ndarray] = []
        # contiguous runs within the split, further cut by group boundaries
        breaks = np.where(np.diff(member_pos) != 1)[0] + 1
        for run in np.split(member_pos, breaks):
            g = groups[run]
            gbreaks = np.where(g[1:] != g[:-1])[0] + 1
            for seg in np.split(run, gbreaks):
                if len(seg) <= context_length:
                    continue  # too short for even one complete window
                first_target = seg[0] + context_length
                cand = np.arange(first_target, seg[-1] + 1, stride, dtype=np.int64)
                keep.append(cand)

        tgt = np.concatenate(keep) if keep else np.zeros(0, dtype=np.int64)
        targets[name] = tgt
        st = {
            "n_rows": int(member_pos.size),
            "n_windows": int(tgt.size),
            "dropped_for_context": int(member_pos.size - tgt.size),
        }
        if ts is not None and tgt.size:
            st["first_target_ts"] = str(pd.Timestamp(ts[tgt.min()]))
            st["last_target_ts"] = str(pd.Timestamp(ts[tgt.max()]))
        stats[name] = st

    spec = WindowSpec(
        dataset_id=ds.identity.dataset_id,
        canonical_sha256="",  # filled by the caller that knows the fingerprint
        split_sha256=split.sha256,
        group_key=group_key,
        context_length=context_length,
        stride=stride,
        feature_columns=tuple(cols),
        feature_schema_sha256="",
        objective=objective,
    )
    ws = WindowSet(spec=spec, matrix=X, row_ids=row_ids, targets=targets, stats=stats)
    ws.sha256 = _hash_windows(spec, targets, row_ids)
    return ws


def finalise_spec(ws: WindowSet, *, canonical_sha256: str, feature_schema_sha256: str) -> WindowSet:
    """Attach dataset fingerprints to the spec and re-hash.

    Kept separate so `build_windows` does not need to re-derive a fingerprint
    (which requires re-reading the whole frame).
    """
    spec = WindowSpec(
        dataset_id=ws.spec.dataset_id,
        canonical_sha256=canonical_sha256,
        split_sha256=ws.spec.split_sha256,
        group_key=ws.spec.group_key,
        context_length=ws.spec.context_length,
        stride=ws.spec.stride,
        feature_columns=ws.spec.feature_columns,
        feature_schema_sha256=feature_schema_sha256,
        objective=ws.spec.objective,
        padding=ws.spec.padding,
    )
    ws.spec = spec
    ws.sha256 = _hash_windows(spec, ws.targets, ws.row_ids)
    return ws


def validate_windows(ws: WindowSet, ds: CanonicalDataset) -> list[str]:
    """Structural problems with a window set. Empty list == valid."""
    problems: list[str] = []
    seen: dict[int, str] = {}
    for name, tgt in ws.targets.items():
        if len(np.unique(tgt)) != len(tgt):
            problems.append(f"split '{name}' has duplicate target rows")
        for t in tgt:
            prev = seen.get(int(t))
            if prev is not None and prev != name:
                problems.append(f"target row {t} appears in '{prev}' and '{name}'")
                break
            seen[int(t)] = name

    L = ws.spec.context_length
    if L > 0:
        groups = ds.frame[ws.spec.group_key].astype(str).to_numpy()
        for name, tgt in ws.targets.items():
            if not len(tgt):
                continue
            if int(tgt.min()) - L < 0:
                problems.append(f"split '{name}' has a window starting before row 0")
            same = groups[tgt] == groups[tgt - L]
            if not same.all():
                problems.append(
                    f"split '{name}': {int((~same).sum())} window(s) cross a "
                    f"'{ws.spec.group_key}' boundary"
                )
    return problems
