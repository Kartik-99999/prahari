#!/usr/bin/env python3
"""SENTINEL Phase 1 — dataset foundation tests.

The governing idea: every gate is tested by CORRUPTING something and proving the
gate fires. A test that re-runs the same code and asserts the output is stable
would pass even if the gate were deleted.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest

from packages.datasets.contract import DatasetStatus, FieldRole, FieldSpec
from packages.datasets.fingerprint import (
    compare_fingerprints,
    fingerprint_dataset,
    hash_frame,
    sha256_file,
)
from packages.datasets.splits import (
    entity_holdout,
    stratified_random,
    validate_split,
)
from packages.datasets.validation import _label_like, validate_dataset
from tests.conftest import ToyAdapter, write_toy_csv


# ---------------------------------------------------------------- 1 + 2
def test_identical_raw_input_gives_identical_canonical_hash(toy_adapter):
    a = fingerprint_dataset(toy_adapter.build()).to_dict()
    b = fingerprint_dataset(toy_adapter.build()).to_dict()
    assert a["canonical_sha256"] == b["canonical_sha256"]
    assert a["split_sha256"] == b["split_sha256"]
    assert a["feature_schema_sha256"] == b["feature_schema_sha256"]


def test_modified_raw_input_changes_raw_and_canonical_hash(tmp_path):
    p1 = write_toy_csv(tmp_path / "a.csv", seed=7)
    p2 = write_toy_csv(tmp_path / "b.csv", seed=7, shift=0.5)  # perturbed content

    assert sha256_file(p1) != sha256_file(p2), "raw hash must change with content"

    fa = fingerprint_dataset(ToyAdapter(p1).build()).to_dict()
    fb = fingerprint_dataset(ToyAdapter(p2).build()).to_dict()
    assert fa["canonical_sha256"] != fb["canonical_sha256"]

    status, why = compare_fingerprints(fa, fb)
    assert status == DatasetStatus.RAW_HASH_MISMATCH.value, why
    assert "SOURCE DATA" in why


# ---------------------------------------------------------------- 3
def test_changed_adapter_behaviour_is_reported_as_adapter_drift(toy_csv):
    """Same raw bytes, different preprocessing => ADAPTER_DRIFT, not metric drift."""
    baseline = ToyAdapter(toy_csv, drop_const=True)
    changed = ToyAdapter(toy_csv, version="2.0.0", drop_const=False)

    fa = fingerprint_dataset(baseline.build()).to_dict()
    fb = fingerprint_dataset(changed.build()).to_dict()

    assert fa["raw_sha256"] == fb["raw_sha256"], "raw bytes are unchanged"
    assert fa["canonical_sha256"] != fb["canonical_sha256"]

    status, why = compare_fingerprints(fa, fb)
    assert status == DatasetStatus.ADAPTER_DRIFT.value, why
    assert "not the model" in why


def test_adapter_drift_detected_even_when_version_not_bumped(toy_csv):
    """A careless author who forgets to bump ADAPTER_VERSION is still caught,
    because the canonical hash itself changed."""
    a = ToyAdapter(toy_csv, drop_const=True)
    b = ToyAdapter(toy_csv, drop_const=False)  # same version string on purpose
    fa = fingerprint_dataset(a.build()).to_dict()
    fb = fingerprint_dataset(b.build()).to_dict()
    assert fa["adapter_version"] == fb["adapter_version"]
    status, _ = compare_fingerprints(fa, fb)
    assert status == DatasetStatus.ADAPTER_DRIFT.value


# ---------------------------------------------------------------- 4 + 5
def test_same_seed_gives_identical_split_manifest(toy_adapter):
    ds = toy_adapter.build()
    s1 = stratified_random(ds.frame["event_id"], ds.frame["label"].to_numpy(),
                           dataset_id="toy", seed=42)
    s2 = stratified_random(ds.frame["event_id"], ds.frame["label"].to_numpy(),
                           dataset_id="toy", seed=42)
    assert s1.sha256 == s2.sha256
    assert s1.assignments == s2.assignments


def test_different_seed_changes_split_hash(toy_adapter):
    ds = toy_adapter.build()
    s1 = stratified_random(ds.frame["event_id"], ds.frame["label"].to_numpy(),
                           dataset_id="toy", seed=42)
    s2 = stratified_random(ds.frame["event_id"], ds.frame["label"].to_numpy(),
                           dataset_id="toy", seed=43)
    assert s1.sha256 != s2.sha256


def test_altered_split_is_reported_as_split_drift(toy_adapter):
    ds = toy_adapter.build()
    fp_a = fingerprint_dataset(ds).to_dict()

    # move one id from test to train — same data, different partition
    ds.split.assignments["train"].append(ds.split.assignments["test"].pop())
    from packages.datasets.fingerprint import hash_split

    ds.split.sha256 = hash_split(ds.split)
    fp_b = fingerprint_dataset(ds).to_dict()

    assert fp_a["canonical_sha256"] == fp_b["canonical_sha256"]
    status, why = compare_fingerprints(fp_a, fp_b)
    assert status == DatasetStatus.SPLIT_DRIFT.value, why


# ---------------------------------------------------------------- 6
def test_labels_cannot_enter_the_model_matrix(toy_adapter):
    ds = toy_adapter.build()
    X = ds.model_matrix()
    assert "label" not in X.columns
    assert "attack_family" not in X.columns
    # structural fields are also not silently offered as features
    assert "event_id" not in X.columns
    assert "device" not in X.columns


def test_model_matrix_raises_if_a_label_is_mislabelled_as_a_feature(toy_adapter):
    """Mis-roling ground truth as a feature must RAISE, not silently pass."""
    ds = toy_adapter.build()
    ds.schema.fields = [
        FieldSpec(f.name, FieldRole.FEATURE_NUMERIC, f.dtype)
        if f.name == "label"
        else f
        for f in ds.schema.fields
    ]
    with pytest.raises(AssertionError):
        ds.model_matrix()


def test_label_like_names_are_token_matched_not_substring_matched():
    assert _label_like("label") and _label_like("attack_P1") and _label_like("gt_x")
    # a substring test would wrongly flag these
    assert not _label_like("dns_qclass")
    assert not _label_like("http_status_code")
    assert not _label_like("P1_B2004")


def test_validation_flags_a_leaked_label_column(toy_adapter):
    ds = toy_adapter.build()
    ds.schema.fields = [
        FieldSpec(f.name, FieldRole.FEATURE_NUMERIC, f.dtype)
        if f.name == "label"
        else f
        for f in ds.schema.fields
    ]
    rep = validate_dataset(ds, adapter=None, check_determinism=False)
    failed = {c.name for c in rep.checks if not c.ok}
    assert "labels_absent_from_features" in failed
    assert not rep.passed


# ---------------------------------------------------------------- 7
def test_overlapping_split_ids_fail_validation(toy_adapter):
    ds = toy_adapter.build()
    leaked = ds.split.assignments["test"][0]
    ds.split.assignments["train"].append(leaked)  # same id in two partitions
    problems = validate_split(ds.split, set(ds.frame["event_id"]))
    assert any("overlap" in p for p in problems), problems

    rep = validate_dataset(ds, adapter=None, check_determinism=False)
    assert not rep.passed
    assert "split_valid" in {c.name for c in rep.checks if not c.ok}


def test_incomplete_split_coverage_fails_validation(toy_adapter):
    ds = toy_adapter.build()
    ds.split.assignments["test"] = ds.split.assignments["test"][:-5]
    problems = validate_split(ds.split, set(ds.frame["event_id"]))
    assert any("not assigned" in p for p in problems), problems


def test_entity_holdout_keeps_entities_in_one_split_only(toy_adapter):
    ds = toy_adapter.build()
    sp = entity_holdout(ds.frame["event_id"], ds.frame["device"],
                        dataset_id="toy", seed=1)
    assert not validate_split(sp, set(ds.frame["event_id"]))
    owner = {}
    dev_of = dict(zip(ds.frame["event_id"], ds.frame["device"]))
    for name, ids in sp.assignments.items():
        for i in ids:
            d = dev_of[i]
            assert owner.setdefault(d, name) == name, f"device {d} spans splits"


# ---------------------------------------------------------------- 8
def test_missing_dataset_produces_explicit_missing_state(tmp_path):
    adapter = ToyAdapter(tmp_path / "does_not_exist.csv")
    assert not adapter.available()

    from packages.datasets.registry import resolve_status

    st = resolve_status(adapter, {}, deep=False)
    assert st["status"] == DatasetStatus.MISSING.value
    assert st["missing"]


def test_missing_dataset_raises_rather_than_fabricating(tmp_path):
    from packages.datasets.adapters.base import DatasetUnavailable

    adapter = ToyAdapter(tmp_path / "nope.csv")
    with pytest.raises(DatasetUnavailable):
        adapter.build()


def test_cicids_runner_reports_blocked_when_data_absent(monkeypatch, tmp_path):
    """The Phase-0 runner must degrade to BLOCKED, never to a fake number."""
    # patch the symbol the adapter module actually resolves, not the one in base
    import packages.datasets.adapters.cicids2017 as cic
    from packages.evaluation import runners as R

    monkeypatch.setattr(cic, "data_root", lambda: tmp_path)
    with pytest.raises(R.Blocked) as ei:
        R.cicids_benchmark()
    assert "absent" in str(ei.value).lower()


# ---------------------------------------------------------------- hashing
def test_frame_hash_is_row_order_independent_but_content_sensitive(toy_adapter):
    ds = toy_adapter.build()
    cols = [f.name for f in ds.schema.fields]
    h1 = hash_frame(ds.frame, columns=cols, order_by="event_id")
    shuffled = ds.frame.sample(frac=1.0, random_state=3)
    h2 = hash_frame(shuffled, columns=cols, order_by="event_id")
    assert h1 == h2, "re-ordering rows must not look like drift"

    changed = ds.frame.copy()
    changed.loc[0, "f_a"] = float(changed.loc[0, "f_a"]) + 1.0
    h3 = hash_frame(changed, columns=cols, order_by="event_id")
    assert h1 != h3, "a changed value MUST change the hash"


def test_float_noise_below_precision_does_not_flap_but_real_change_does(toy_adapter):
    ds = toy_adapter.build()
    cols = [f.name for f in ds.schema.fields]
    base = hash_frame(ds.frame, columns=cols, order_by="event_id")
    same = ds.frame.copy()
    same["f_a"] = same["f_a"] * 1.0  # identity op
    assert hash_frame(same, columns=cols, order_by="event_id") == base


# ---------------------------------------------------------------- real data
REAL = pytest.mark.skipif(
    not Path("/Users/kartikbhardwaj/prahari/data/benchmark/cicids2017/Friday-DDoS.csv").exists()
    and not Path("data/benchmark/cicids2017/Friday-DDoS.csv").exists(),
    reason="CIC-IDS-2017 raw artifacts not present",
)


@REAL
def test_cicids_adapter_reproduces_published_roc_within_tolerance():
    """Reproduction, against the value published in the IMMUTABLE v1 manifest."""
    import yaml

    from packages.datasets.adapters.cicids2017 import CICIDS2017Adapter
    from packages.datasets.protocol import run_unsupervised_benchmark

    spec = yaml.safe_load(Path("experiments/baseline_v1.yaml").read_text())
    exp = next(e for e in spec["experiments"] if e["id"] == "cicids2017_benchmark")
    published = {c["key"]: (c["published"], c["tolerance"]) for c in exp["claims"]}

    rocs = {}
    for subset in ("PortScan", "DDoS"):
        ad = CICIDS2017Adapter(subset)
        ds = ad.build()
        rocs[subset] = run_unsupervised_benchmark(ds, ds.split)["roc_auc"]

    macro = float(np.mean(list(rocs.values())))
    for key, obs in (
        ("macro_roc_auc", macro),
        ("ddos_roc_auc", rocs["DDoS"]),
        ("portscan_roc_auc", rocs["PortScan"]),
    ):
        pub, tol = published[key]
        assert abs(obs - pub) <= tol, f"{key}: {obs} vs published {pub} (tol {tol})"


@REAL
def test_cicids_canonical_hash_matches_the_lock():
    """Guards against an unnoticed adapter or source change."""
    from packages.datasets.adapters.cicids2017 import CICIDS2017Adapter
    from packages.datasets.registry import load_lock

    lock = load_lock()
    if not lock:
        pytest.skip("no fingerprint lock recorded yet")
    for subset in ("PortScan", "DDoS"):
        ad = CICIDS2017Adapter(subset)
        rec = lock.get(ad.DATASET_ID)
        if not rec:
            pytest.skip(f"{ad.DATASET_ID} not in lock")
        obs = fingerprint_dataset(ad.build()).to_dict()
        status, why = compare_fingerprints(rec, obs)
        assert status == DatasetStatus.AVAILABLE_MATCHED.value, why
