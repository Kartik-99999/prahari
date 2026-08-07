#!/usr/bin/env python3
"""TON_IoT (network) adapter — modern IoT/IIoT behaviour with real entities.

Chosen to complement CIC-IDS-2017, which has neither entities nor timestamps.
TON_IoT's network CSV carries source/destination IP and port, protocol/service
categoricals, and a 10-way attack-family label — so it supports the entity and
graph experiments CIC cannot.

WHAT THIS DISTRIBUTION DOES NOT HAVE: the flattened `train_test_network.csv`
drops the original `ts` column. There is therefore NO timestamp role here — it
is absent, not fabricated. Temporal experiments must use HAI (or the original
per-day TON_IoT captures, which are a separate acquisition).

Field roles are assigned conservatively:
  * high-cardinality free text (URIs, user agents, TLS subjects, DNS queries)
    is METADATA, not a categorical feature — naive one-hot encoding of those
    would memorise individual hosts rather than learn behaviour
  * `label` and `type` are EVALUATION-ONLY and cannot reach a model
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
from packages.datasets.splits import stratified_random

ADAPTER_VERSION = "1.0.0"
SEED = 42

NUMERIC = [
    "src_port", "dst_port", "duration", "src_bytes", "dst_bytes", "missed_bytes",
    "src_pkts", "src_ip_bytes", "dst_pkts", "dst_ip_bytes",
    "dns_qclass", "dns_qtype", "dns_rcode",
    "http_trans_depth", "http_request_body_len", "http_response_body_len",
    "http_status_code",
]

CATEGORICAL = [
    "proto", "service", "conn_state",
    "dns_AA", "dns_RD", "dns_RA", "dns_rejected",
    "ssl_version", "ssl_cipher", "ssl_resumed", "ssl_established",
    "http_method", "http_version",
    "weird_name", "weird_notice",
]

#: free-text / high-cardinality — kept for provenance, NOT offered as features
METADATA = [
    "dns_query", "ssl_subject", "ssl_issuer",
    "http_uri", "http_user_agent",
    "http_orig_mime_types", "http_resp_mime_types", "weird_addl",
]


class TONIoTAdapter(DatasetAdapter):
    ADAPTER_VERSION = ADAPTER_VERSION
    DATASET_ID = "ton_iot.network"
    DOMAIN = "iot_network"

    def __init__(self, seed: int = SEED):
        self.seed = seed

    @property
    def identity(self) -> DatasetIdentity:
        return DatasetIdentity(
            dataset_id=self.DATASET_ID,
            version="TON_IoT/train_test_network",
            domain=self.DOMAIN,
            description=(
                "TON_IoT IIoT network telemetry (Zeek-derived) with source/"
                "destination entities and a 10-way attack family label. "
                "No timestamp in this distribution."
            ),
            adapter_version=self.ADAPTER_VERSION,
        )

    @property
    def source(self) -> DatasetSource:
        return DatasetSource(
            name="TON_IoT (network)",
            official_reference="https://research.unsw.edu.au/projects/toniot-datasets",
            licence="Free for academic/research use with citation (UNSW Canberra)",
            redistributable=False,
            retrieval_url=(
                "https://huggingface.co/datasets/codymlewis/TON_IoT_network/"
                "resolve/main/train_test_network.csv"
            ),
            mirror_of="https://research.unsw.edu.au/projects/toniot-datasets",
            notes=(
                "Fetched from a public Hugging Face mirror of the UNSW "
                "train/test network CSV; the substitution is explicit and the "
                "raw SHA-256 is recorded. This flattened distribution omits the "
                "original `ts` column. Raw data is NOT committed to git."
            ),
        )

    def raw_artifacts(self) -> list[RawArtifact]:
        return [
            RawArtifact(
                logical_name="train_test_network.csv",
                path=data_root() / "benchmark" / "ton_iot" / "train_test_network.csv",
            )
        ]

    def canonicalize(self) -> CanonicalDataset:
        if not self.available():
            raise DatasetUnavailable(self.DATASET_ID, self.missing_artifacts())
        df = pd.read_csv(self.raw_artifacts()[0].path, low_memory=False)
        df.columns = [c.strip() for c in df.columns]

        num = [c for c in NUMERIC if c in df.columns]
        cat = [c for c in CATEGORICAL if c in df.columns]
        meta = [c for c in METADATA if c in df.columns]

        out = pd.DataFrame()
        out["event_id"] = [f"ton#{i}" for i in range(len(df))]
        for c in ("src_ip", "dst_ip"):
            if c in df.columns:
                out[c] = df[c].astype(str)

        n = df[num].apply(pd.to_numeric, errors="coerce")
        n = n.replace([np.inf, -np.inf], np.nan).fillna(0.0).astype(float)
        for c in num:
            out[c] = n[c]
        for c in cat:
            out[c] = df[c].astype(str).fillna("-")
        for c in meta:
            out[c] = df[c].astype(str)

        out["label"] = pd.to_numeric(df["label"], errors="coerce").fillna(0).astype(int)
        out["attack_family"] = df["type"].astype(str)

        fields = [
            FieldSpec("event_id", FieldRole.EVENT_ID, "str",
                      "synthesized from source row index (no id in source)"),
        ]
        if "src_ip" in out:
            fields.append(FieldSpec("src_ip", FieldRole.ENDPOINT_SRC, "str"))
        if "dst_ip" in out:
            fields.append(FieldSpec("dst_ip", FieldRole.ENDPOINT_DST, "str"))
        fields += [FieldSpec(c, FieldRole.FEATURE_NUMERIC, "float") for c in num]
        fields += [FieldSpec(c, FieldRole.FEATURE_CATEGORICAL, "str") for c in cat]
        fields += [
            FieldSpec(c, FieldRole.METADATA, "str",
                      "high-cardinality free text — excluded from model features")
            for c in meta
        ]
        fields += [
            FieldSpec("label", FieldRole.LABEL, "int", "1 = attack, 0 = normal"),
            FieldSpec("attack_family", FieldRole.ATTACK_FAMILY, "str",
                      "backdoor / ddos / dos / injection / mitm / password / "
                      "ransomware / scanning / xss / normal"),
        ]

        return CanonicalDataset(
            identity=self.identity,
            source=self.source,
            schema=CanonicalSchema(fields=fields),
            frame=out,
            notes={
                "absent_roles": ["timestamp"],
                "metadata_excluded_from_features": meta,
                "rationale": (
                    "ports kept as numeric features (standard for TON_IoT "
                    "baselines); free-text fields demoted to metadata to avoid "
                    "entity memorisation"
                ),
            },
        )

    def default_split(self, ds: CanonicalDataset) -> SplitManifest:
        """Class-stratified random 50/25/25 — the standard supervised-comparable protocol."""
        return stratified_random(
            ds.frame["event_id"],
            ds.frame["label"].to_numpy(),
            dataset_id=self.DATASET_ID,
            seed=self.seed,
        )
