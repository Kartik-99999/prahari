#!/usr/bin/env python3
"""Shared fixtures for the SENTINEL dataset tests.

Tests run against a SYNTHETIC adapter over a tiny generated CSV, not the real
multi-hundred-megabyte datasets. That keeps the suite fast and — more
importantly — lets a test MUTATE its input to prove a gate fires. A test that
only re-runs the same code and asserts the answer is stable proves nothing about
whether the gate would catch corruption.

Tests that genuinely need the real datasets are marked and skip when absent.
"""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.datasets.adapters.base import DatasetAdapter  # noqa: E402
from packages.datasets.contract import (  # noqa: E402
    CanonicalDataset,
    CanonicalSchema,
    DatasetIdentity,
    DatasetSource,
    FieldRole,
    FieldSpec,
    RawArtifact,
)
from packages.datasets.splits import stratified_random  # noqa: E402


def write_toy_csv(path: Path, n: int = 400, seed: int = 7, shift: float = 0.0) -> Path:
    """A small labelled table. `shift` perturbs the content for drift tests."""
    rng = np.random.default_rng(seed)
    y = (rng.random(n) < 0.3).astype(int)
    df = pd.DataFrame(
        {
            "f_a": rng.normal(size=n) + y * 2.0 + shift,
            "f_b": rng.gamma(2.0, size=n),
            "f_const": np.ones(n),
            "proto": rng.choice(["tcp", "udp"], size=n),
            "device": rng.choice([f"dev{i}" for i in range(8)], size=n),
            "Label": np.where(y == 1, "ATTACK", "BENIGN"),
        }
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(path, index=False)
    return path


class ToyAdapter(DatasetAdapter):
    """Minimal but complete adapter used to exercise the contract."""

    ADAPTER_VERSION = "1.0.0"
    DATASET_ID = "toy.synthetic"
    DOMAIN = "synthetic_test"

    def __init__(self, csv: Path, *, version: str | None = None, drop_const: bool = True):
        self.csv = Path(csv)
        if version:
            self.ADAPTER_VERSION = version
        self.drop_const = drop_const

    @property
    def identity(self) -> DatasetIdentity:
        return DatasetIdentity(
            dataset_id=self.DATASET_ID,
            version="1",
            domain=self.DOMAIN,
            description="synthetic fixture",
            adapter_version=self.ADAPTER_VERSION,
        )

    @property
    def source(self) -> DatasetSource:
        return DatasetSource(
            name="toy", official_reference="n/a", licence="n/a",
            redistributable=True,
        )

    def raw_artifacts(self) -> list[RawArtifact]:
        return [RawArtifact(logical_name="toy.csv", path=self.csv)]

    def canonicalize(self) -> CanonicalDataset:
        df = pd.read_csv(self.csv)
        y = (df["Label"].str.upper() != "BENIGN").astype(int)
        num = ["f_a", "f_b", "f_const"]
        if self.drop_const:
            num = [c for c in num if df[c].nunique() > 1]

        out = pd.DataFrame()
        out["event_id"] = [f"toy#{i}" for i in range(len(df))]
        out["device"] = df["device"].astype(str)
        for c in num:
            out[c] = df[c].astype(float)
        out["proto"] = df["proto"].astype(str)
        out["label"] = y.to_numpy()
        out["attack_family"] = df["Label"].astype(str)

        fields = [
            FieldSpec("event_id", FieldRole.EVENT_ID, "str"),
            FieldSpec("device", FieldRole.ENTITY, "str"),
        ]
        fields += [FieldSpec(c, FieldRole.FEATURE_NUMERIC, "float") for c in num]
        fields += [
            FieldSpec("proto", FieldRole.FEATURE_CATEGORICAL, "str"),
            FieldSpec("label", FieldRole.LABEL, "int"),
            FieldSpec("attack_family", FieldRole.ATTACK_FAMILY, "str"),
        ]
        return CanonicalDataset(
            identity=self.identity,
            source=self.source,
            schema=CanonicalSchema(fields=fields),
            frame=out,
            notes={"absent_roles": ["timestamp"]},
        )

    def default_split(self, ds):
        return stratified_random(
            ds.frame["event_id"], ds.frame["label"].to_numpy(),
            dataset_id=self.DATASET_ID, seed=42,
        )


@pytest.fixture
def toy_csv(tmp_path: Path) -> Path:
    return write_toy_csv(tmp_path / "toy.csv")


@pytest.fixture
def toy_adapter(toy_csv: Path) -> ToyAdapter:
    return ToyAdapter(toy_csv)


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return _REPO_ROOT


def write_toy_temporal_csv(path: Path, n_per_group: int = 300, groups: int = 3,
                           seed: int = 11, shift: float = 0.0) -> Path:
    """A tiny multi-capture time series with real 1-second timestamps."""
    rng = np.random.default_rng(seed)
    rows = []
    for g in range(groups):
        t0 = pd.Timestamp("2020-01-01 00:00:00") + pd.Timedelta(days=g)
        base = np.sin(np.linspace(0, 12, n_per_group)) + shift
        y = (rng.random(n_per_group) < 0.1).astype(int)
        rows.append(
            pd.DataFrame(
                {
                    "time": [t0 + pd.Timedelta(seconds=i) for i in range(n_per_group)],
                    "s_a": base + rng.normal(0, 0.05, n_per_group) + y * 1.5,
                    "s_b": rng.normal(0, 1.0, n_per_group),
                    "s_const": np.zeros(n_per_group),
                    "attack": y,
                    "capture": f"cap{g}",
                }
            )
        )
    df = pd.concat(rows, ignore_index=True)
    path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(path, index=False)
    return path


class ToyTemporalAdapter(DatasetAdapter):
    """Temporal fixture: timestamps + capture groups + labels."""

    ADAPTER_VERSION = "1.0.0"
    DATASET_ID = "toy.temporal"
    DOMAIN = "synthetic_test"

    def __init__(self, csv: Path):
        self.csv = Path(csv)

    @property
    def identity(self) -> DatasetIdentity:
        return DatasetIdentity(
            dataset_id=self.DATASET_ID, version="1", domain=self.DOMAIN,
            description="synthetic temporal fixture",
            adapter_version=self.ADAPTER_VERSION,
        )

    @property
    def source(self) -> DatasetSource:
        return DatasetSource(name="toy-temporal", official_reference="n/a",
                             licence="n/a", redistributable=True)

    def raw_artifacts(self) -> list[RawArtifact]:
        return [RawArtifact(logical_name="toy_temporal.csv", path=self.csv)]

    def canonicalize(self) -> CanonicalDataset:
        df = pd.read_csv(self.csv, parse_dates=["time"])
        feats = ["s_a", "s_b", "s_const"]
        out = pd.DataFrame()
        out["event_id"] = [f"{c}#{i}" for c, i in
                           zip(df["capture"], df.groupby("capture").cumcount())]
        out["timestamp"] = df["time"]
        out["source_file"] = df["capture"].astype(str)
        for c in feats:
            out[c] = df[c].astype(float)
        out["label"] = df["attack"].astype(int)

        fields = [
            FieldSpec("event_id", FieldRole.EVENT_ID, "str"),
            FieldSpec("timestamp", FieldRole.TIMESTAMP, "datetime64[ns]"),
            FieldSpec("source_file", FieldRole.METADATA, "str"),
        ]
        fields += [FieldSpec(c, FieldRole.FEATURE_NUMERIC, "float") for c in feats]
        fields.append(FieldSpec("label", FieldRole.LABEL, "int"))
        return CanonicalDataset(
            identity=self.identity, source=self.source,
            schema=CanonicalSchema(fields=fields), frame=out, notes={},
        )

    def default_split(self, ds):
        from packages.datasets.splits import temporal_group_cutoff

        return temporal_group_cutoff(
            ds.frame["event_id"], ds.frame["timestamp"], ds.frame["source_file"],
            dataset_id=self.DATASET_ID,
            assignment={"cap0": "train", "cap1": "val", "cap2": "test"},
        )


@pytest.fixture
def toy_temporal(tmp_path: Path):
    csv = write_toy_temporal_csv(tmp_path / "tt.csv")
    return ToyTemporalAdapter(csv)
