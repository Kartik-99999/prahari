#!/usr/bin/env python3
"""PRAHARÍ SENTINEL — deterministic, materialized split manifests.

A `random_state=42` buried in a script is not reproducible infrastructure: it is
reproducible only as long as nobody touches the row order, the library version,
or the sampling call order. So splits are MATERIALIZED — the actual record ids
per partition are written down and hashed.

Three strategies:

  stratified_random   class-balanced random partition (the historical protocol)
  temporal            train on the past, test on the future — no shuffling
  entity_holdout      whole entities (user/host/device/IP) held out, so a model
                      cannot memorise an entity and score it in test

`cicids_legacy_5025_25` deliberately reproduces the EXACT arithmetic of
`services/ueba/benchmark.py::_split` — same rng construction, same per-class
shuffle order, same integer cut points — so the historical published result is
reproducible bit-for-bit. It is a frozen compatibility shim, not a template:
new experiments should use the general strategies above.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from packages.datasets.contract import SplitManifest
from packages.datasets.fingerprint import hash_split

SPLITS = ("train", "val", "test")


def _finalise(
    dataset_id: str,
    strategy: str,
    seed: int | None,
    config: dict,
    assignments: dict[str, list[str]],
) -> SplitManifest:
    sm = SplitManifest(
        dataset_id=dataset_id,
        strategy=strategy,
        seed=seed,
        config=config,
        assignments={k: list(map(str, v)) for k, v in assignments.items()},
    )
    sm.sha256 = hash_split(sm)
    return sm


def stratified_random(
    ids: pd.Series,
    y: np.ndarray,
    *,
    dataset_id: str,
    seed: int = 42,
    fractions: tuple[float, float, float] = (0.5, 0.25, 0.25),
) -> SplitManifest:
    """Class-stratified random partition over record ids."""
    ids = ids.reset_index(drop=True)
    rng = np.random.default_rng(seed)
    out: dict[str, list[str]] = {k: [] for k in SPLITS}
    a_frac, b_frac = fractions[0], fractions[0] + fractions[1]
    for cls in np.unique(y):
        ci = np.where(y == cls)[0]
        rng.shuffle(ci)
        n = len(ci)
        a, b = int(n * a_frac), int(n * b_frac)
        out["train"] += ids.iloc[ci[:a]].tolist()
        out["val"] += ids.iloc[ci[a:b]].tolist()
        out["test"] += ids.iloc[ci[b:]].tolist()
    return _finalise(
        dataset_id,
        "stratified_random",
        seed,
        {"fractions": list(fractions)},
        out,
    )


def cicids_legacy_5025_25(
    ids: pd.Series, y: np.ndarray, *, dataset_id: str, seed: int = 42
) -> SplitManifest:
    """EXACT reproduction of services/ueba/benchmark.py::_split.

    Frozen compatibility shim. The original:
        rng = np.random.default_rng(SEED)
        for cls in (0, 1):
            ci = np.where(y == cls)[0]; rng.shuffle(ci)
            a, b = int(n*0.5), int(n*0.75)
    A SINGLE rng is advanced across classes in the order (0, 1) — reproducing
    that consumption order is what makes the historical numbers reproducible.
    """
    ids = ids.reset_index(drop=True)
    rng = np.random.default_rng(seed)
    out: dict[str, list[str]] = {k: [] for k in SPLITS}
    for cls in (0, 1):
        ci = np.where(y == cls)[0]
        rng.shuffle(ci)
        n = len(ci)
        a, b = int(n * 0.5), int(n * 0.75)
        out["train"] += ids.iloc[np.sort(ci[:a])].tolist()
        out["val"] += ids.iloc[np.sort(ci[a:b])].tolist()
        out["test"] += ids.iloc[np.sort(ci[b:])].tolist()
    return _finalise(
        dataset_id,
        "cicids_legacy_5025_25",
        seed,
        {"fractions": [0.5, 0.25, 0.25], "reproduces": "services/ueba/benchmark.py::_split"},
        out,
    )


def temporal(
    ids: pd.Series,
    timestamps: pd.Series,
    *,
    dataset_id: str,
    fractions: tuple[float, float, float] = (0.5, 0.25, 0.25),
) -> SplitManifest:
    """Train on the past, validate next, test on the future. No shuffling.

    This is the generalization protocol the blueprint asks for (§10 temporal
    generalization). It is a SEPARATE experiment from the historical result and
    must never replace it.
    """
    df = pd.DataFrame({"id": ids.reset_index(drop=True).astype(str),
                       "ts": pd.to_datetime(timestamps.reset_index(drop=True), errors="coerce")})
    if df["ts"].isna().all():
        raise ValueError(f"{dataset_id}: no parseable timestamps — temporal split impossible")
    df = df.sort_values("ts", kind="mergesort").reset_index(drop=True)
    n = len(df)
    a = int(n * fractions[0])
    b = int(n * (fractions[0] + fractions[1]))
    out = {
        "train": df["id"].iloc[:a].tolist(),
        "val": df["id"].iloc[a:b].tolist(),
        "test": df["id"].iloc[b:].tolist(),
    }
    bounds = {
        k: {
            "first": str(df["ts"].iloc[lo]) if hi > lo else None,
            "last": str(df["ts"].iloc[hi - 1]) if hi > lo else None,
        }
        for k, (lo, hi) in {"train": (0, a), "val": (a, b), "test": (b, n)}.items()
    }
    return _finalise(
        dataset_id, "temporal", None,
        {"fractions": list(fractions), "time_bounds": bounds}, out,
    )


def entity_holdout(
    ids: pd.Series,
    entities: pd.Series,
    *,
    dataset_id: str,
    seed: int = 42,
    fractions: tuple[float, float, float] = (0.5, 0.25, 0.25),
) -> SplitManifest:
    """Hold out whole ENTITIES, so no entity appears in two partitions.

    Prevents a model memorising a device/host and being scored on it in test —
    the site-holdout axis of the blueprint's evaluation program.
    """
    df = pd.DataFrame({"id": ids.reset_index(drop=True).astype(str),
                       "ent": entities.reset_index(drop=True).astype(str)})
    uniq = np.array(sorted(df["ent"].unique()))
    rng = np.random.default_rng(seed)
    rng.shuffle(uniq)
    n = len(uniq)
    a, b = int(n * fractions[0]), int(n * (fractions[0] + fractions[1]))
    assign = {
        **{e: "train" for e in uniq[:a]},
        **{e: "val" for e in uniq[a:b]},
        **{e: "test" for e in uniq[b:]},
    }
    df["split"] = df["ent"].map(assign)
    out = {k: df.loc[df["split"] == k, "id"].tolist() for k in SPLITS}
    return _finalise(
        dataset_id, "entity_holdout", seed,
        {"fractions": list(fractions), "n_entities": int(n)}, out,
    )


def predefined(
    assignments: dict[str, list[str]], *, dataset_id: str, note: str = ""
) -> SplitManifest:
    """A split the dataset itself defines (e.g. HAI ships train/test files)."""
    return _finalise(dataset_id, "predefined", None, {"note": note}, assignments)


# --------------------------------------------------------------------------


def validate_split(split: SplitManifest, all_ids: set[str] | None = None) -> list[str]:
    """Structural problems with a split. Empty list == valid."""
    problems: list[str] = []
    seen: dict[str, str] = {}
    for name, members in split.assignments.items():
        if len(members) != len(set(members)):
            dupes = len(members) - len(set(members))
            problems.append(f"split '{name}' contains {dupes} duplicate id(s)")
        for m in members:
            prev = seen.get(m)
            if prev is not None and prev != name:
                problems.append(
                    f"id {m!r} appears in both '{prev}' and '{name}' (split overlap)"
                )
                break
            seen[m] = name
    if all_ids is not None:
        covered = set(seen)
        missing = all_ids - covered
        extra = covered - all_ids
        if missing:
            problems.append(f"{len(missing)} record(s) not assigned to any split")
        if extra:
            problems.append(f"{len(extra)} split id(s) not present in the dataset")
    for name in SPLITS:
        if not split.assignments.get(name):
            problems.append(f"split '{name}' is empty")
    return problems
