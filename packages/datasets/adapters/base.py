#!/usr/bin/env python3
"""PRAHARÍ SENTINEL — the adapter base class.

An adapter turns raw files into a `CanonicalDataset` plus a `SplitManifest`.
Everything a dataset needs to be usable by a model lives behind this interface,
so Phase 2+ never writes dataset-specific code.

Contract for implementers:

  * `ADAPTER_VERSION` MUST be bumped whenever canonicalization changes. That is
    what turns an invisible preprocessing change into a reported ADAPTER_DRIFT
    instead of an apparent model regression.
  * Never fabricate a field the source does not have. If there is no timestamp,
    emit no timestamp column and let `available_roles` say so.
  * Label columns must be given `FieldRole.LABEL` / `ATTACK_FAMILY` so the
    contract's leakage barrier keeps them away from models.
  * Canonicalization must be deterministic: same bytes in, same hash out.
"""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from pathlib import Path

import pandas as pd

from packages.datasets.contract import (
    CanonicalDataset,
    DatasetIdentity,
    DatasetSource,
    RawArtifact,
    SplitManifest,
)
from packages.datasets.fingerprint import sha256_file

_REPO_ROOT = Path(__file__).resolve().parents[3]


def data_root() -> Path:
    """Where raw datasets live. Never inside the repo tree that gets committed."""
    env = os.getenv("PRAHARI_DATA_ROOT")
    if env:
        return Path(env)
    local = _REPO_ROOT / "data"
    if (local / "benchmark").exists():
        return local
    primary = Path("/Users/kartikbhardwaj/prahari/data")
    return primary if primary.exists() else local


class DatasetAdapter(ABC):
    """Base class for every dataset adapter."""

    ADAPTER_VERSION: str = "0.0.0"
    DATASET_ID: str = ""
    DOMAIN: str = ""

    # -- identity ------------------------------------------------------------
    @property
    @abstractmethod
    def identity(self) -> DatasetIdentity: ...

    @property
    @abstractmethod
    def source(self) -> DatasetSource: ...

    @abstractmethod
    def raw_artifacts(self) -> list[RawArtifact]: ...

    # -- data ----------------------------------------------------------------
    @abstractmethod
    def canonicalize(self) -> CanonicalDataset:
        """Raw files -> canonical frame + schema. Must be deterministic."""

    @abstractmethod
    def default_split(self, ds: CanonicalDataset) -> SplitManifest:
        """The split this dataset's *historical/primary* protocol uses."""

    # -- helpers -------------------------------------------------------------
    def hashed_artifacts(self) -> list[RawArtifact]:
        out = []
        for a in self.raw_artifacts():
            p = Path(a.path)
            if p.exists():
                a.sha256 = a.sha256 or sha256_file(p)
                a.bytes_ = p.stat().st_size
            out.append(a)
        return out

    def available(self) -> bool:
        return all(Path(a.path).exists() for a in self.raw_artifacts())

    def missing_artifacts(self) -> list[str]:
        return [str(a.path) for a in self.raw_artifacts() if not Path(a.path).exists()]

    def build(self, *, with_split: bool = True) -> CanonicalDataset:
        """Canonicalize + attach the default split. The normal entry point.

        Availability is enforced HERE, not left to each adapter: a missing file
        must surface as `DatasetUnavailable` (which callers translate to a
        MISSING status) rather than as whatever error the parser happens to
        raise. Reporting "missing" honestly is the contract.
        """
        if not self.available():
            raise DatasetUnavailable(self.DATASET_ID, self.missing_artifacts())
        ds = self.canonicalize()
        ds.raw_artifacts = self.hashed_artifacts()
        if with_split:
            ds.split = self.default_split(ds)
        return ds

    # -- schema convenience --------------------------------------------------
    @staticmethod
    def numeric_frame(df: pd.DataFrame, cols: list[str]) -> pd.DataFrame:
        out = df[cols].apply(pd.to_numeric, errors="coerce")
        return out.astype(float)


class DatasetUnavailable(RuntimeError):
    """Raised when raw artifacts are absent. Callers report MISSING, never fake."""

    def __init__(self, dataset_id: str, missing: list[str]):
        self.dataset_id = dataset_id
        self.missing = missing
        super().__init__(
            f"{dataset_id}: raw artifacts absent: {', '.join(missing[:4])}"
            + (" ..." if len(missing) > 4 else "")
        )
