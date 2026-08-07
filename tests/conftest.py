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
