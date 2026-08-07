#!/usr/bin/env python3
"""PRAHARÍ SENTINEL — dataset registry and status resolution.

One place that knows every dataset, whether its raw bytes are present and
unchanged, and — if something differs — WHICH LAYER moved.

`resolve_status` is the function that keeps preprocessing changes from being
misread as model regressions: it compares the recorded fingerprint against the
observed one and returns MISSING / RAW_HASH_MISMATCH / ADAPTER_DRIFT /
SPLIT_DRIFT / AVAILABLE_MATCHED. METRIC_DRIFT is reserved for the claim layer
(`packages/evaluation`) — by construction it can only be reported once the data
layers have all matched, which is exactly the guarantee we want.
"""

from __future__ import annotations

import json
from pathlib import Path

from packages.datasets.adapters.base import DatasetAdapter
from packages.datasets.adapters.cicids2017 import CICIDS2017Adapter
from packages.datasets.adapters.hai import HAIAdapter
from packages.datasets.adapters.ton_iot import TONIoTAdapter
from packages.datasets.contract import DatasetStatus
from packages.datasets.fingerprint import (
    compare_fingerprints,
    fingerprint_dataset,
    sha256_file,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]
LOCK_PATH = _REPO_ROOT / "experiments" / "datasets" / "fingerprints.lock.json"


def build_registry() -> dict[str, DatasetAdapter]:
    """Every dataset SENTINEL knows about."""
    adapters: list[DatasetAdapter] = [
        CICIDS2017Adapter("PortScan"),
        CICIDS2017Adapter("DDoS"),
        TONIoTAdapter(),
        HAIAdapter(),
    ]
    return {a.DATASET_ID: a for a in adapters}


def load_lock() -> dict:
    if LOCK_PATH.exists():
        return json.loads(LOCK_PATH.read_text())
    return {}


def save_lock(lock: dict) -> None:
    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    LOCK_PATH.write_text(json.dumps(lock, indent=2, sort_keys=True))


def raw_state(adapter: DatasetAdapter) -> dict:
    """Cheap check: presence + raw hashes, without canonicalizing."""
    arts = []
    for a in adapter.raw_artifacts():
        p = Path(a.path)
        arts.append(
            {
                "logical_name": a.logical_name,
                "path": str(p),
                "exists": p.exists(),
                "sha256": sha256_file(p) if p.exists() else None,
                "bytes": p.stat().st_size if p.exists() else None,
            }
        )
    return {
        "dataset_id": adapter.DATASET_ID,
        "adapter_version": adapter.ADAPTER_VERSION,
        "domain": adapter.DOMAIN,
        "artifacts": arts,
        "available": all(a["exists"] for a in arts) and bool(arts),
    }


def resolve_status(
    adapter: DatasetAdapter, lock: dict | None = None, *, deep: bool = False
) -> dict:
    """Determine this dataset's status, localising any difference to a layer.

    deep=False  presence + raw hashes only (fast; `datasets-status`)
    deep=True   full canonicalization + split + fingerprint (`datasets-verify`)
    """
    lock = lock if lock is not None else load_lock()
    recorded = lock.get(adapter.DATASET_ID, {})
    state = raw_state(adapter)

    if not state["available"]:
        missing = [a["path"] for a in state["artifacts"] if not a["exists"]]
        return {
            **state,
            "status": DatasetStatus.MISSING.value,
            "explanation": f"{len(missing)} raw artifact(s) absent",
            "missing": missing,
        }

    observed_raw = {a["logical_name"]: a["sha256"] for a in state["artifacts"]}

    # raw-only comparison first — cheapest and most specific
    exp_raw = (recorded.get("raw_sha256") or {})
    for name, exp in exp_raw.items():
        obs = observed_raw.get(name)
        if obs is None:
            return {**state, "status": DatasetStatus.MISSING.value,
                    "explanation": f"raw artifact '{name}' absent"}
        if exp and obs != exp:
            return {
                **state,
                "status": DatasetStatus.RAW_HASH_MISMATCH.value,
                "explanation": (
                    f"raw '{name}' hash {exp[:12]} -> {obs[:12]}: the SOURCE DATA "
                    "changed. Any metric difference is a data change, not a model change."
                ),
            }

    if not deep:
        status = (
            DatasetStatus.AVAILABLE_MATCHED.value
            if recorded
            else DatasetStatus.AVAILABLE_MATCHED.value
        )
        return {
            **state,
            "status": status,
            "explanation": (
                "raw artifacts present and hashes match the lock"
                if recorded
                else "raw artifacts present (no lock entry yet — run datasets-verify)"
            ),
            "locked": bool(recorded),
        }

    ds = adapter.build()
    fp = fingerprint_dataset(ds).to_dict()
    status, explanation = compare_fingerprints(recorded, fp)
    return {
        **state,
        "status": status,
        "explanation": explanation,
        "fingerprint": fp,
        "summary": ds.summary(),
        "split_sizes": ds.split.sizes if ds.split else {},
        "locked": bool(recorded),
    }
