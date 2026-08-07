#!/usr/bin/env python3
"""CIC-IDS-2017 adapter — REPRODUCES the existing published protocol exactly.

This adapter is deliberately NOT an improvement. It re-implements, step for
step, the canonicalization already performed by `services/ueba/benchmark.py`,
because Phase 1's acceptance criterion is reproduction of the published number
(macro ROC 0.845 / DDoS 0.910 / PortScan 0.781), not a better benchmark.

Faithfully preserved from the original, including its quirks:

  1. column names stripped of whitespace
  2. `Label` -> binary (BENIGN=0, anything else=1)
  3. all non-label columns coerced numeric (`errors="coerce"`)
  4. +/-inf -> NaN -> 0.0
  5. ZERO-VARIANCE COLUMNS DROPPED OVER THE WHOLE FILE (see the leakage note)
  6. deterministic stratified subsample to MAX_ROWS with a single
     `default_rng(42)` consumed in class order (0, then 1)

LEAKAGE NOTE (preserved, not fixed): step 5 chooses which columns to keep using
statistics over ALL rows, including the eventual test rows. That is a mild
transductive dependency. It is preserved here because changing it would change
the published number, and Phase 1 is reproduction. It is recorded in
`notes["known_leakage"]` so Phase 2 can address it deliberately as its own
measured change rather than silently.

WHAT THIS DATASET DOES NOT HAVE: the MachineLearningCVE CSVs begin at
`Destination Port` — there is no Flow ID, no source/destination IP, and no
timestamp. Those roles are therefore ABSENT from the schema rather than
fabricated, which is why this dataset is unsuitable on its own for the temporal
and graph work in later phases.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from packages.datasets.adapters.base import DatasetAdapter, DatasetUnavailable, data_root
from packages.datasets.contract import (
    CanonicalDataset,
    CanonicalSchema,
    DatasetIdentity,
    DatasetSource,
    FieldRole,
    FieldSpec,
    RawArtifact,
    SplitManifest,
)
from packages.datasets.splits import cicids_legacy_5025_25

#: Bump ONLY when canonicalization changes. Drives ADAPTER_DRIFT detection.
ADAPTER_VERSION = "1.0.0"

SEED = 42
MAX_ROWS = 80_000  # matches services/ueba/benchmark.py::MAX_ROWS

#: subset name -> filename, matching data/README.md and the original SUBSETS map
SUBSET_FILES = {
    "PortScan": "Friday-PortScan.csv",
    "DDoS": "Friday-DDoS.csv",
}


class CICIDS2017Adapter(DatasetAdapter):
    """One CIC-IDS-2017 day-subset (PortScan or DDoS)."""

    ADAPTER_VERSION = ADAPTER_VERSION
    DOMAIN = "network_flow"

    def __init__(self, subset: str = "DDoS", max_rows: int = MAX_ROWS, seed: int = SEED):
        if subset not in SUBSET_FILES:
            raise KeyError(f"unknown CIC subset {subset!r}; have {list(SUBSET_FILES)}")
        self.subset = subset
        self.max_rows = max_rows
        self.seed = seed
        self.DATASET_ID = f"cicids2017.{subset.lower()}"

    # -- identity ------------------------------------------------------------
    @property
    def identity(self) -> DatasetIdentity:
        return DatasetIdentity(
            dataset_id=self.DATASET_ID,
            version="MachineLearningCVE/2017",
            domain=self.DOMAIN,
            description=(
                f"CIC-IDS-2017 {self.subset} — CICFlowMeter bidirectional flow "
                "statistics. No entity or timestamp fields in this distribution."
            ),
            adapter_version=self.ADAPTER_VERSION,
        )

    @property
    def source(self) -> DatasetSource:
        return DatasetSource(
            name="CIC-IDS-2017 (MachineLearningCVE)",
            official_reference="https://www.unb.ca/cic/datasets/ids-2017.html",
            licence="Free for research use with citation (Canadian Institute for Cybersecurity, UNB)",
            redistributable=False,
            retrieval_url=(
                "https://huggingface.co/datasets/c01dsnap/CIC-IDS2017/resolve/main/"
                f"{'Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv' if self.subset == 'PortScan' else 'Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv'}"
            ),
            mirror_of="https://www.unb.ca/cic/datasets/ids-2017.html",
            notes=(
                "The canonical UNB distribution is registration-gated, so the "
                "identical CSVs are fetched from the public Hugging Face mirror "
                "c01dsnap/CIC-IDS2017. The substitution is explicit and the raw "
                "SHA-256 is recorded so the exact bytes used are auditable. "
                "Raw data is NOT committed to git."
            ),
        )

    def raw_artifacts(self) -> list[RawArtifact]:
        base = data_root() / "benchmark" / "cicids2017"
        return [
            RawArtifact(
                logical_name=SUBSET_FILES[self.subset],
                path=base / SUBSET_FILES[self.subset],
            )
        ]

    # -- canonicalization ----------------------------------------------------
    def canonicalize(self) -> CanonicalDataset:
        if not self.available():
            raise DatasetUnavailable(self.DATASET_ID, self.missing_artifacts())
        path = self.raw_artifacts()[0].path

        # --- steps 1-4: exactly services/ueba/benchmark.py::preprocess -------
        df = pd.read_csv(path)
        df.columns = [c.strip() for c in df.columns]
        label_col = next(c for c in df.columns if c.lower() == "label")
        raw_label = df[label_col].astype(str)
        y = (raw_label.str.upper() != "BENIGN").astype(int).to_numpy()

        feat = df.drop(columns=[label_col])
        feat = feat.apply(pd.to_numeric, errors="coerce")
        feat = feat.replace([np.inf, -np.inf], np.nan).fillna(0.0)

        # --- step 5: drop zero-variance columns (whole-file statistic) -------
        nunique = feat.nunique()
        keep = [c for c in feat.columns if nunique[c] > 1]
        feat = feat[keep]

        # --- step 6: deterministic stratified subsample ----------------------
        rng = np.random.default_rng(self.seed)
        n_total = len(feat)
        idx = np.arange(n_total)
        if n_total > self.max_rows:
            idx_keep = []
            for cls in (0, 1):
                cls_idx = np.where(y == cls)[0]
                frac = self.max_rows / n_total
                n = max(1, int(round(len(cls_idx) * frac)))
                idx_keep.append(
                    rng.choice(cls_idx, size=min(n, len(cls_idx)), replace=False)
                )
            idx = np.sort(np.concatenate(idx_keep))

        out = feat.iloc[idx].reset_index(drop=True)
        out.insert(0, "event_id", [f"{self.subset}#{i}" for i in idx])
        out["label"] = y[idx]
        out["attack_family"] = raw_label.iloc[idx].to_numpy()

        fields = [FieldSpec("event_id", FieldRole.EVENT_ID, "str",
                            "synthesized from (subset, source row index) — the raw "
                            "CSVs carry no id; positional, deterministic, not fabricated semantics")]
        fields += [FieldSpec(c, FieldRole.FEATURE_NUMERIC, "float") for c in keep]
        fields += [
            FieldSpec("label", FieldRole.LABEL, "int", "1 = attack, 0 = BENIGN"),
            FieldSpec("attack_family", FieldRole.ATTACK_FAMILY, "str",
                      "original Label string (BENIGN / PortScan / DDoS)"),
        ]
        schema = CanonicalSchema(fields=fields)

        return CanonicalDataset(
            identity=self.identity,
            source=self.source,
            schema=schema,
            frame=out,
            notes={
                "protocol": "reproduces services/ueba/benchmark.py::preprocess exactly",
                "max_rows": self.max_rows,
                "seed": self.seed,
                "n_rows_before_subsample": int(n_total),
                "dropped_zero_variance_columns": int(len(nunique) - len(keep)),
                "known_leakage": (
                    "zero-variance column selection uses statistics over ALL rows "
                    "including test — a mild transductive dependency preserved "
                    "from the published protocol; do not 'fix' silently"
                ),
                "absent_roles": ["timestamp", "entity", "endpoint_src", "endpoint_dst"],
            },
        )

    def default_split(self, ds: CanonicalDataset) -> SplitManifest:
        """The historical stratified 50/25/25 — reproduces the published result."""
        return cicids_legacy_5025_25(
            ds.frame["event_id"],
            ds.frame["label"].to_numpy(),
            dataset_id=self.DATASET_ID,
            seed=self.seed,
        )
