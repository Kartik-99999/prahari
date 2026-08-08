#!/usr/bin/env python3
"""SENTINEL Phase 2 — temporal window and training-discipline gates.

As in Phase 1, every gate is tested by breaking something and proving the gate
fires. The training tests use a tiny synthetic time series and 2 epochs, so the
suite stays fast enough to run on every change.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest

from packages.datasets.splits import temporal_group_cutoff, validate_split
from packages.datasets.windows import build_windows, validate_windows

REPO = Path(__file__).resolve().parents[1]
torch = pytest.importorskip("torch", reason="research extra not installed")


# ----------------------------------------------------------------- 1
def test_window_generation_is_deterministic(toy_temporal):
    ds = toy_temporal.build()
    a = build_windows(ds, ds.split, context_length=8)
    b = build_windows(ds, ds.split, context_length=8)
    assert a.sha256 == b.sha256
    for s in a.targets:
        assert np.array_equal(a.targets[s], b.targets[s])


# ----------------------------------------------------------------- 2
@pytest.mark.parametrize(
    "kwargs",
    [
        {"context_length": 16},
        {"stride": 2},
        {"feature_columns": ["s_a"]},
    ],
)
def test_window_hash_changes_when_config_changes(toy_temporal, kwargs):
    ds = toy_temporal.build()
    base = build_windows(ds, ds.split, context_length=8)
    other = build_windows(ds, ds.split, **{"context_length": 8, **kwargs})
    assert base.sha256 != other.sha256, f"hash did not change for {kwargs}"


def test_window_hash_changes_when_split_changes(toy_temporal):
    ds = toy_temporal.build()
    base = build_windows(ds, ds.split, context_length=8)
    # perturb membership while STAYING chronological (an out-of-order assignment
    # is correctly rejected by the chronology guard — see the guard's own test)
    other_split = temporal_group_cutoff(
        ds.frame["event_id"], ds.frame["timestamp"], ds.frame["source_file"],
        dataset_id=ds.identity.dataset_id,
        assignment={"cap0": "train", "cap1": "val", "cap2": "test"},
        truncate_at="2020-01-01 00:02:00", truncate_groups={"cap0"},
    )
    other = build_windows(ds, other_split, context_length=8)
    assert base.sha256 != other.sha256


# ----------------------------------------------------------------- 3
def test_chronology_guard_rejects_an_out_of_order_assignment(toy_temporal):
    """The guard must refuse a split whose partitions are not time-ordered."""
    ds = toy_temporal.build()
    with pytest.raises(ValueError, match="not strictly chronological"):
        temporal_group_cutoff(
            ds.frame["event_id"], ds.frame["timestamp"], ds.frame["source_file"],
            dataset_id=ds.identity.dataset_id,
            assignment={"cap0": "train", "cap1": "test", "cap2": "val"},
        )


def test_no_train_val_test_window_overlap(toy_temporal):
    ds = toy_temporal.build()
    ws = build_windows(ds, ds.split, context_length=8)
    assert not validate_windows(ws, ds)
    tr, va, te = (set(ws.targets[s].tolist()) for s in ("train", "val", "test"))
    assert not (tr & va) and not (tr & te) and not (va & te)


def test_windows_never_cross_a_capture_boundary(toy_temporal):
    ds = toy_temporal.build()
    ws = build_windows(ds, ds.split, context_length=8, group_key="source_file")
    groups = ds.frame["source_file"].to_numpy()
    for s, tgt in ws.targets.items():
        if not len(tgt):
            continue
        for off in range(0, ws.spec.context_length + 1):
            assert (groups[tgt] == groups[tgt - off]).all(), f"{s} crosses a boundary"


def test_split_itself_is_strictly_chronological(toy_temporal):
    ds = toy_temporal.build()
    assert not validate_split(ds.split, set(ds.frame["event_id"]))
    b = ds.split.config["time_bounds"]
    assert b["train"]["last"] < b["val"]["first"] < b["test"]["first"]


# ----------------------------------------------------------------- 4
def test_preprocessing_is_fit_on_train_rows_only(toy_temporal):
    from packages.research.experiment import Preprocessor

    ds = toy_temporal.build()
    pos = {r: i for i, r in enumerate(ds.frame["event_id"].astype(str))}
    train_pos = np.array([pos[i] for i in ds.split.assignments["train"]])
    all_pos = np.arange(len(ds.frame))

    cols = ds.schema.model_columns
    pre_train = Preprocessor.fit(ds.frame, cols, train_pos)
    pre_all = Preprocessor.fit(ds.frame, cols, all_pos)

    # statistics must come from the training rows, and must differ from all-rows
    expected = ds.frame.iloc[train_pos][pre_train.keep_columns].to_numpy(float)
    assert np.allclose(pre_train.mean, expected.mean(axis=0))
    assert not np.allclose(pre_train.mean, pre_all.mean), "train-only fit is a no-op here"
    assert pre_train.fitted_on_rows == len(train_pos)
    assert pre_train.to_dict()["fit_scope"] == "TRAIN ROWS ONLY"


def test_constant_column_removal_uses_train_only(toy_temporal):
    """The deliberate correction of the historical CIC behaviour."""
    from packages.research.experiment import Preprocessor

    ds = toy_temporal.build()
    pos = {r: i for i, r in enumerate(ds.frame["event_id"].astype(str))}
    train_pos = np.array([pos[i] for i in ds.split.assignments["train"]])
    pre = Preprocessor.fit(ds.frame, ds.schema.model_columns, train_pos)
    assert "s_const" in pre.dropped_constant
    assert "s_const" not in pre.keep_columns


# ----------------------------------------------------------------- 5 + 6
def test_labels_cannot_be_requested_as_window_features(toy_temporal):
    ds = toy_temporal.build()
    with pytest.raises(AssertionError):
        build_windows(
            ds, ds.split, context_length=8,
            feature_columns=[*ds.schema.model_columns, "label"],
        )


def test_deliberate_leakage_injection_fails(toy_temporal):
    """Rename the label so it evades the role check — the name guard must catch it."""
    ds = toy_temporal.build()
    ds.frame["gt_malicious"] = ds.frame["label"]
    with pytest.raises(AssertionError):
        build_windows(
            ds, ds.split, context_length=8,
            feature_columns=[*ds.schema.model_columns, "gt_malicious"],
        )


def test_window_matrix_contains_no_label_values(toy_temporal):
    ds = toy_temporal.build()
    ws = build_windows(ds, ds.split, context_length=8)
    assert "label" not in ws.spec.feature_columns
    x, y = ws.gather(ws.targets["test"][:16])
    lab = ds.frame["label"].to_numpy()[ws.targets["test"][:16]]
    # no feature column may equal the label vector
    for j in range(y.shape[1]):
        assert not np.array_equal(y[:, j], lab.astype(y.dtype))


# ----------------------------------------------------------------- 7
def test_shuffle_ablation_actually_reorders_and_preserves_values(toy_temporal):
    from packages.research.experiment import _prepare

    ds = toy_temporal.build()
    ws = build_windows(ds, ds.split, context_length=8)
    pos = ws.targets["test"][:64]
    rng = np.random.default_rng(0)
    x_norm, _ = _prepare(ws, pos, False, None, "gru")
    x_shuf, _ = _prepare(ws, pos, True, rng, "gru")

    xn, xs = x_norm.numpy(), x_shuf.numpy()
    assert xn.shape == xs.shape
    assert not np.allclose(xn, xs), "shuffle ablation did not change the ordering"
    # same values, different order: sorting along time must match
    assert np.allclose(np.sort(xn, axis=1), np.sort(xs, axis=1))


def test_shuffle_is_a_noop_for_the_single_step_control(toy_temporal):
    from packages.research.experiment import _prepare

    ds = toy_temporal.build()
    ws = build_windows(ds, ds.split, context_length=8)
    pos = ws.targets["test"][:32]
    a, _ = _prepare(ws, pos, False, None, "mlp_ae")
    b, _ = _prepare(ws, pos, True, np.random.default_rng(1), "mlp_ae")
    assert np.allclose(a.numpy(), b.numpy()), "the non-temporal control must be unaffected"


# ----------------------------------------------------------------- 8
def test_no_padding_rows_are_invented(toy_temporal):
    """padding='none': incomplete windows are DROPPED, never synthesised."""
    ds = toy_temporal.build()
    L = 8
    ws = build_windows(ds, ds.split, context_length=L)
    assert ws.spec.padding == "none"
    for s, tgt in ws.targets.items():
        n_rows = len(ds.split.assignments[s])
        n_groups = ds.frame.loc[
            ds.frame["event_id"].isin(set(ds.split.assignments[s])), "source_file"
        ].nunique()
        assert len(tgt) == n_rows - L * n_groups
        # every window's context lies inside the real matrix
        assert int(tgt.min()) - L >= 0


# ----------------------------------------------------------------- 9
def _tiny_train(ws, kind, seed, epochs=2):
    from packages.research.experiment import TrainConfig, train_model
    from packages.research.models import ModelConfig

    cfg = ModelConfig(f"t_{kind}", kind, ws.matrix.shape[1], ws.spec.context_length, hidden=16, latent=8)
    tcfg = TrainConfig(epochs=epochs, batch_size=64, seed=seed, early_stop_patience=99)
    return train_model(ws, cfg, tcfg)


def test_same_seed_reproduces_the_same_scores(toy_temporal):
    ds = toy_temporal.build()
    ws = build_windows(ds, ds.split, context_length=8)
    a = _tiny_train(ws, "gru", 42)
    b = _tiny_train(ws, "gru", 42)
    assert np.allclose(a["test_scores"], b["test_scores"], atol=1e-6)
    assert a["selected_epoch"] == b["selected_epoch"]


def test_different_seeds_give_different_scores(toy_temporal):
    ds = toy_temporal.build()
    ws = build_windows(ds, ds.split, context_length=8)
    a = _tiny_train(ws, "gru", 42)
    b = _tiny_train(ws, "gru", 7)
    assert not np.allclose(a["test_scores"], b["test_scores"])


# ----------------------------------------------------------------- 12
def test_test_split_is_not_scored_during_training(toy_temporal, monkeypatch):
    """Checkpoint selection must never observe the test partition."""
    import packages.research.experiment as ex

    ds = toy_temporal.build()
    ws = build_windows(ds, ds.split, context_length=8)

    calls: list[str] = []
    real = ex.score_split

    def spy(model, w, split, cfg, kind="sequence"):
        calls.append(split)
        return real(model, w, split, cfg, kind)

    monkeypatch.setattr(ex, "score_split", spy)
    _tiny_train(ws, "gru", 42, epochs=3)

    assert calls, "score_split was never called"
    assert calls.count("test") == 1, f"test scored {calls.count('test')} times"
    assert calls[-1] == "test", "test must be scored last, after selection"
    assert set(calls[:-1]) == {"val"}, f"non-val split scored during training: {set(calls[:-1])}"


def test_checkpoint_selection_is_unaffected_by_test_data(toy_temporal):
    """Behavioural proof: corrupt TEST rows; the selected epoch must not move."""
    ds = toy_temporal.build()
    ws = build_windows(ds, ds.split, context_length=8)
    clean = _tiny_train(ws, "gru", 42, epochs=3)

    ws2 = build_windows(ds, ds.split, context_length=8)
    ws2.matrix = ws2.matrix.copy()
    ws2.matrix[ws2.targets["test"]] += 1000.0  # destroy the test partition
    dirty = _tiny_train(ws2, "gru", 42, epochs=3)

    assert clean["selected_epoch"] == dirty["selected_epoch"]
    assert np.allclose(clean["val_scores"], dirty["val_scores"], atol=1e-6)
    assert not np.allclose(clean["test_scores"], dirty["test_scores"])


# ----------------------------------------------------------------- 10 + 11
def test_phase0_freeze_baseline_still_green():
    r = subprocess.run(
        [sys.executable, "scripts/freeze_baseline.py", "--only", "ueba_scenario1",
         "--out", "/tmp/p2_freeze.json"],
        cwd=REPO, capture_output=True, text=True,
    )
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.skipif(
    not (Path("/Users/kartikbhardwaj/prahari/data/benchmark/hai_21_03/train1.csv.gz").exists()
         or Path("data/benchmark/hai_21_03/train1.csv.gz").exists()),
    reason="HAI raw artifacts not present",
)
def test_phase1_dataset_fingerprints_unchanged():
    """Phase 2 must not have perturbed any Phase 1 canonical form or split."""
    from packages.datasets.contract import DatasetStatus
    from packages.datasets.fingerprint import compare_fingerprints, fingerprint_dataset
    from packages.datasets.registry import build_registry, load_lock

    lock = load_lock()
    assert lock, "fingerprint lock missing"
    for did, ad in build_registry().items():
        if not ad.available():
            continue
        rec = lock.get(did)
        assert rec, f"{did} absent from the lock"
        status, why = compare_fingerprints(rec, fingerprint_dataset(ad.build()).to_dict())
        assert status == DatasetStatus.AVAILABLE_MATCHED.value, f"{did}: {why}"


def test_hai_temporal_split_is_a_new_artifact_not_a_replacement():
    """The historical predefined split must still be the adapter's default."""
    from packages.datasets.adapters.hai import HAIAdapter

    ad = HAIAdapter()
    if not ad.available():
        pytest.skip("HAI raw artifacts not present")
    ds = ad.build()
    assert ds.split.strategy == "predefined", (
        "Phase 2 must not change the adapter's historical default split"
    )


def test_research_package_is_not_imported_by_services():
    """torch must not become a runtime dependency of PRAHARÍ."""
    hits = []
    for p in (REPO / "services").rglob("*.py"):
        txt = p.read_text()
        if "packages.research" in txt or "import torch" in txt:
            hits.append(str(p.relative_to(REPO)))
    assert not hits, f"services/ must not depend on research code or torch: {hits}"
