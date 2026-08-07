#!/usr/bin/env python3
"""PRAHARÍ SENTINEL — the dataset contract.

One canonical interface every dataset must satisfy, so Phase 2+ models consume
datasets without dataset-specific code, and so a change in *data* can never be
mistaken for a change in *model*.

The six required types:

  DatasetIdentity      who this dataset is (id, version, domain, schema/adapter versions)
  DatasetSource        where it came from, under what licence, and whether we may redistribute
  RawArtifact          one downloaded file + its content hash
  CanonicalDataset     the normalized frame + its schema + role assignment
  SplitManifest        exactly which records are train / validation / test
  DatasetFingerprint   the content-addressed identity of all of the above

The central safety property is FIELD ROLES. Every canonical column is assigned a
role, and only `FEATURE_*` roles are ever handed to a model. Labels and attack
families carry EVALUATION_ONLY roles and are physically separated by
`CanonicalDataset.model_matrix()`, which additionally re-runs PRAHARÍ's existing
`assert_no_leakage` name guard. Ground truth cannot reach a model by accident.

Fields that a dataset genuinely does not have are ABSENT — never fabricated.
CIC-IDS-2017's MachineLearningCVE CSVs carry no timestamp and no source IP, so
its canonical form has neither, and `DatasetIdentity.available_roles` records
that honestly so downstream phases can skip it for temporal/graph work.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

import pandas as pd

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

CANONICAL_SCHEMA_VERSION = "1.0.0"


class FieldRole(str, Enum):
    """What a canonical column is FOR. Governs who is allowed to read it."""

    # --- model-consumable ---------------------------------------------------
    FEATURE_NUMERIC = "feature_numeric"
    FEATURE_CATEGORICAL = "feature_categorical"

    # --- structure / identity (usable for grouping, splitting, graphs) ------
    EVENT_ID = "event_id"
    TIMESTAMP = "timestamp"
    ENTITY = "entity"  # user / host / device
    ENDPOINT_SRC = "endpoint_src"
    ENDPOINT_DST = "endpoint_dst"
    ACTIVITY = "activity"  # modality / activity type

    # --- EVALUATION ONLY: never reaches a model ----------------------------
    LABEL = "label"
    ATTACK_FAMILY = "attack_family"

    # --- bookkeeping --------------------------------------------------------
    SPLIT = "split"
    METADATA = "metadata"


#: Roles a model may consume.
MODEL_ROLES = frozenset({FieldRole.FEATURE_NUMERIC, FieldRole.FEATURE_CATEGORICAL})

#: Roles that are ground truth. Reading these outside evaluation is a bug.
EVALUATION_ONLY_ROLES = frozenset({FieldRole.LABEL, FieldRole.ATTACK_FAMILY})

#: Roles that describe structure — legitimate for splitting, grouping and graph
#: construction, but not fed to a model as a raw feature without an encoder.
STRUCTURAL_ROLES = frozenset(
    {
        FieldRole.EVENT_ID,
        FieldRole.TIMESTAMP,
        FieldRole.ENTITY,
        FieldRole.ENDPOINT_SRC,
        FieldRole.ENDPOINT_DST,
        FieldRole.ACTIVITY,
    }
)


@dataclass(frozen=True)
class FieldSpec:
    name: str
    role: FieldRole
    dtype: str
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "role": self.role.value,
            "dtype": self.dtype,
            "description": self.description,
        }


@dataclass
class CanonicalSchema:
    """The ordered role assignment for a canonical dataset."""

    fields: list[FieldSpec]
    schema_version: str = CANONICAL_SCHEMA_VERSION

    def names(self, *roles: FieldRole) -> list[str]:
        want = set(roles)
        return [f.name for f in self.fields if f.role in want]

    @property
    def model_columns(self) -> list[str]:
        return [f.name for f in self.fields if f.role in MODEL_ROLES]

    @property
    def evaluation_columns(self) -> list[str]:
        return [f.name for f in self.fields if f.role in EVALUATION_ONLY_ROLES]

    @property
    def available_roles(self) -> list[str]:
        return sorted({f.role.value for f in self.fields})

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "fields": [f.to_dict() for f in self.fields],
        }


@dataclass(frozen=True)
class DatasetSource:
    """Provenance of the raw bytes, including redistribution constraints."""

    name: str
    official_reference: str
    licence: str
    redistributable: bool
    retrieval_url: str = ""
    mirror_of: str = ""
    notes: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "official_reference": self.official_reference,
            "licence": self.licence,
            "redistributable": self.redistributable,
            "retrieval_url": self.retrieval_url,
            "mirror_of": self.mirror_of,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class DatasetIdentity:
    dataset_id: str
    version: str
    domain: str  # network_flow | iot_network | ics_process | synthetic_enterprise
    description: str
    adapter_version: str
    schema_version: str = CANONICAL_SCHEMA_VERSION

    def to_dict(self) -> dict:
        return {
            "dataset_id": self.dataset_id,
            "version": self.version,
            "domain": self.domain,
            "description": self.description,
            "adapter_version": self.adapter_version,
            "schema_version": self.schema_version,
        }


@dataclass
class RawArtifact:
    """One raw input file and its content hash."""

    logical_name: str
    path: Path
    sha256: str | None = None
    bytes_: int | None = None
    retrieved_at: str = ""

    @property
    def exists(self) -> bool:
        return Path(self.path).exists()

    def to_dict(self) -> dict:
        return {
            "logical_name": self.logical_name,
            "path": str(self.path),
            "exists": self.exists,
            "sha256": self.sha256,
            "bytes": self.bytes_,
            "retrieved_at": self.retrieved_at,
        }


@dataclass
class SplitManifest:
    """A MATERIALIZED split: which record ids belong to which partition.

    Not a random_state buried in a script — the actual assignment, hashed, so a
    changed split is detectable as SPLIT_DRIFT rather than silently shifting a
    metric.
    """

    dataset_id: str
    strategy: str  # stratified_random | temporal | entity_holdout | predefined
    seed: int | None
    config: dict
    assignments: dict[str, list[str]]  # split -> ordered record ids
    sha256: str = ""

    @property
    def sizes(self) -> dict[str, int]:
        return {k: len(v) for k, v in self.assignments.items()}

    def index_of(self, split: str) -> list[str]:
        return self.assignments.get(split, [])

    def to_dict(self, *, include_assignments: bool = True) -> dict:
        d = {
            "dataset_id": self.dataset_id,
            "strategy": self.strategy,
            "seed": self.seed,
            "config": self.config,
            "sizes": self.sizes,
            "sha256": self.sha256,
        }
        if include_assignments:
            d["assignments"] = self.assignments
        return d


@dataclass
class DatasetFingerprint:
    """Content-addressed identity: raw bytes, canonical form, split, schema."""

    dataset_id: str
    adapter_version: str
    schema_version: str
    raw_sha256: dict[str, str] = field(default_factory=dict)
    canonical_sha256: str = ""
    split_sha256: str = ""
    feature_schema_sha256: str = ""
    n_records: int = 0

    def to_dict(self) -> dict:
        return {
            "dataset_id": self.dataset_id,
            "adapter_version": self.adapter_version,
            "schema_version": self.schema_version,
            "raw_sha256": self.raw_sha256,
            "canonical_sha256": self.canonical_sha256,
            "split_sha256": self.split_sha256,
            "feature_schema_sha256": self.feature_schema_sha256,
            "n_records": self.n_records,
        }


@dataclass
class CanonicalDataset:
    """A normalized dataset plus the role assignment that protects its labels."""

    identity: DatasetIdentity
    source: DatasetSource
    schema: CanonicalSchema
    frame: pd.DataFrame
    raw_artifacts: list[RawArtifact] = field(default_factory=list)
    split: SplitManifest | None = None
    notes: dict = field(default_factory=dict)

    # -- the leakage barrier ------------------------------------------------
    def model_matrix(self, ids: list[str] | None = None) -> pd.DataFrame:
        """Feature columns ONLY, with the no-leakage guard re-asserted.

        This is the single supported way for a model to read a dataset. It
        raises rather than silently dropping, because a label reaching a model
        is a correctness failure, not a warning.
        """
        cols = self.schema.model_columns
        forbidden = set(self.schema.evaluation_columns)
        overlap = forbidden.intersection(cols)
        if overlap:
            raise AssertionError(
                f"evaluation-only columns present in model matrix: {sorted(overlap)}"
            )

        # Re-use PRAHARÍ's existing name-based guard (severity / gt_ / label ...)
        from services.ueba.features import assert_no_leakage

        assert_no_leakage(cols)

        df = self.frame
        if ids is not None:
            df = df[df[self._id_col()].isin(set(ids))]
        return df[cols]

    def labels(self, ids: list[str] | None = None) -> pd.Series:
        """Ground truth. Evaluation code only."""
        lab = self.schema.names(FieldRole.LABEL)
        if not lab:
            raise KeyError(f"{self.identity.dataset_id} has no LABEL column")
        df = self.frame
        if ids is not None:
            df = df[df[self._id_col()].isin(set(ids))]
        return df[lab[0]]

    def attack_families(self) -> pd.Series | None:
        fam = self.schema.names(FieldRole.ATTACK_FAMILY)
        return self.frame[fam[0]] if fam else None

    def _id_col(self) -> str:
        ids = self.schema.names(FieldRole.EVENT_ID)
        if not ids:
            raise KeyError(f"{self.identity.dataset_id} has no EVENT_ID column")
        return ids[0]

    @property
    def id_column(self) -> str:
        return self._id_col()

    @property
    def has_timestamps(self) -> bool:
        return bool(self.schema.names(FieldRole.TIMESTAMP))

    @property
    def has_entities(self) -> bool:
        return bool(
            self.schema.names(
                FieldRole.ENTITY, FieldRole.ENDPOINT_SRC, FieldRole.ENDPOINT_DST
            )
        )

    def summary(self) -> dict:
        return {
            **self.identity.to_dict(),
            "n_records": int(len(self.frame)),
            "n_model_features": len(self.schema.model_columns),
            "available_roles": self.schema.available_roles,
            "has_timestamps": self.has_timestamps,
            "has_entities": self.has_entities,
            "label_balance": (
                float(self.labels().mean())
                if self.schema.names(FieldRole.LABEL)
                else None
            ),
        }


class DatasetStatus(str, Enum):
    """Why a dataset is or is not usable — and WHICH layer changed.

    The point of separating these: a changed preprocessing pipeline must never
    be reported as if the model's performance moved.
    """

    AVAILABLE_MATCHED = "AVAILABLE_MATCHED"  # raw + canonical + split all match
    MISSING = "MISSING"  # raw artifacts absent
    RAW_HASH_MISMATCH = "RAW_HASH_MISMATCH"  # source data changed
    ADAPTER_DRIFT = "ADAPTER_DRIFT"  # same raw, different canonical form
    SPLIT_DRIFT = "SPLIT_DRIFT"  # same canonical, different partition
    METRIC_DRIFT = "METRIC_DRIFT"  # all data identical, metric moved
