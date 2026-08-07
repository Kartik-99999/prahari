#!/usr/bin/env python3
"""HAI 21.03 adapter — ICS/OT process telemetry with real timestamps.

Chosen as the OT/ICS complement. HAI is collected from a hardware-in-the-loop
industrial control testbed (boiler, turbine, water-treatment, HIL simulation)
and provides what neither CIC-IDS-2017 nor TON_IoT does: a genuine
**1-second-resolution timestamped** process time series with attack labels.

That matters directly for PRAHARÍ, whose OT plane is currently modelled
synthetically (`packages/scenario/ot_scenario.py`), and for Phase 2, where
sequence models need real temporal structure rather than shuffled flow records.

Licence: CC BY-SA 4.0 — the only one of the three datasets that is genuinely
redistributable. Even so, raw files are NOT committed to git.

FILE SELECTION (declared, not hidden): HAI 21.03 ships 8 gzipped CSVs totalling
~187 MB compressed. The default canonical build uses `train1` plus all five
`test` files at FULL 1-second resolution — preserving temporal continuity, which
a stride-based subsample would destroy. `train2`/`train3` are additional
attack-free periods excluded by default for memory; pass `files=` to include
them. The selection is part of the adapter config and therefore part of the
canonical hash.

SPLIT: HAI ships train (attack-free) and test (with attacks) files but no
official validation split. Our declared protocol assigns train1 -> train,
test1+test2 -> val, test3+test4+test5 -> test, so validation contains attacks
and can select detectors without ever touching the test partition.
"""

from __future__ import annotations

import gzip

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
from packages.datasets.splits import predefined

ADAPTER_VERSION = "1.0.0"

DEFAULT_FILES = ["train1", "test1", "test2", "test3", "test4", "test5"]

#: our declared partition (HAI ships no official validation split)
SPLIT_ASSIGNMENT = {
    "train1": "train", "train2": "train", "train3": "train",
    "test1": "val", "test2": "val",
    "test3": "test", "test4": "test", "test5": "test",
}

LABEL_COL = "attack"
PROCESS_LABEL_COLS = ["attack_P1", "attack_P2", "attack_P3"]
TIME_COL = "time"


class HAIAdapter(DatasetAdapter):
    ADAPTER_VERSION = ADAPTER_VERSION
    DATASET_ID = "hai.21_03"
    DOMAIN = "ics_process"

    def __init__(self, files: list[str] | None = None):
        self.files = list(files) if files else list(DEFAULT_FILES)

    @property
    def identity(self) -> DatasetIdentity:
        return DatasetIdentity(
            dataset_id=self.DATASET_ID,
            version="HAI 21.03",
            domain=self.DOMAIN,
            description=(
                "HIL-based Augmented ICS security dataset — 1-second process "
                "telemetry from a boiler/turbine/water-treatment testbed with "
                "labelled attacks. Real timestamps."
            ),
            adapter_version=self.ADAPTER_VERSION,
        )

    @property
    def source(self) -> DatasetSource:
        return DatasetSource(
            name="HAI (HIL-based Augmented ICS) Security Dataset 21.03",
            official_reference="https://github.com/icsdataset/hai",
            licence="CC BY-SA 4.0",
            redistributable=True,
            retrieval_url="https://raw.githubusercontent.com/icsdataset/hai/master/hai-21.03/",
            mirror_of="",
            notes=(
                "Fetched from the maintainers' official GitHub repository (not a "
                "third-party mirror). CC BY-SA 4.0 permits redistribution with "
                "attribution and share-alike; raw files are still kept out of git "
                "for repository hygiene, not licence reasons."
            ),
        )

    def raw_artifacts(self) -> list[RawArtifact]:
        base = data_root() / "benchmark" / "hai_21_03"
        return [
            RawArtifact(logical_name=f"{f}.csv.gz", path=base / f"{f}.csv.gz")
            for f in self.files
        ]

    def canonicalize(self) -> CanonicalDataset:
        if not self.available():
            raise DatasetUnavailable(self.DATASET_ID, self.missing_artifacts())

        frames = []
        for art in self.raw_artifacts():
            stem = art.logical_name.replace(".csv.gz", "")
            with gzip.open(art.path, "rt") as fh:
                d = pd.read_csv(fh)
            d.columns = [c.strip() for c in d.columns]
            d["_source_file"] = stem
            frames.append(d)
        df = pd.concat(frames, ignore_index=True)

        proc_cols = [
            c
            for c in df.columns
            if c not in {TIME_COL, LABEL_COL, "_source_file", *PROCESS_LABEL_COLS}
        ]
        num = df[proc_cols].apply(pd.to_numeric, errors="coerce")
        num = num.replace([np.inf, -np.inf], np.nan).fillna(0.0).astype(float)

        out = pd.DataFrame()
        out["event_id"] = [
            f"{s}#{i}" for s, i in zip(df["_source_file"], df.groupby("_source_file").cumcount())
        ]
        out["timestamp"] = pd.to_datetime(df[TIME_COL], errors="coerce")
        out["source_file"] = df["_source_file"].astype(str)
        for c in proc_cols:
            out[c] = num[c]

        out["label"] = pd.to_numeric(df[LABEL_COL], errors="coerce").fillna(0).astype(int)

        present_proc_labels = [c for c in PROCESS_LABEL_COLS if c in df.columns]
        if present_proc_labels:
            fam = df[present_proc_labels].apply(pd.to_numeric, errors="coerce").fillna(0)
            out["attack_family"] = [
                "+".join([c.replace("attack_", "") for c in present_proc_labels if r[c] > 0]) or "none"
                for _, r in fam.iterrows()
            ]

        fields = [
            FieldSpec("event_id", FieldRole.EVENT_ID, "str",
                      "source file + within-file row index"),
            FieldSpec("timestamp", FieldRole.TIMESTAMP, "datetime64[ns]",
                      "1-second sampling of the ICS process"),
            FieldSpec("source_file", FieldRole.METADATA, "str",
                      "originating HAI capture file — drives the predefined split"),
        ]
        fields += [FieldSpec(c, FieldRole.FEATURE_NUMERIC, "float") for c in proc_cols]
        fields.append(FieldSpec("label", FieldRole.LABEL, "int", "1 = attack present"))
        if present_proc_labels:
            fields.append(
                FieldSpec("attack_family", FieldRole.ATTACK_FAMILY, "str",
                          "which process(es) were under attack (P1/P2/P3), derived "
                          "from the per-process attack flags")
            )

        return CanonicalDataset(
            identity=self.identity,
            source=self.source,
            schema=CanonicalSchema(fields=fields),
            frame=out,
            notes={
                "files_included": self.files,
                "resolution": "full 1-second (no stride) — temporal continuity preserved",
                "absent_roles": ["entity", "endpoint_src", "endpoint_dst"],
                "split_protocol": (
                    "declared by PRAHARÍ, not shipped by HAI: train1->train, "
                    "test1+test2->val, test3..5->test"
                ),
            },
        )

    def default_split(self, ds: CanonicalDataset) -> SplitManifest:
        f = ds.frame
        assignments: dict[str, list[str]] = {"train": [], "val": [], "test": []}
        for stem, grp in f.groupby("source_file", sort=True):
            target = SPLIT_ASSIGNMENT.get(str(stem))
            if target is None:
                continue
            assignments[target] += grp["event_id"].tolist()
        return predefined(
            assignments,
            dataset_id=self.DATASET_ID,
            note=(
                "HAI ships attack-free train files and labelled test files but no "
                "official validation split; val is taken from test1+test2 so "
                "detector selection never touches the test partition"
            ),
        )
