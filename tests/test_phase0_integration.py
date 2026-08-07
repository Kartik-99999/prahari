#!/usr/bin/env python3
"""SENTINEL Phase 1 — Phase-0 framework must survive being extended.

Two properties matter more than any new feature:
  1. the drift gate still fails when a claim moves
  2. the overlay mechanism CANNOT be used to make a failing result pass
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from packages.evaluation.metrics import (
    Claim,
    EvidenceClass,
    Observation,
    check_claim,
)
from packages.evaluation.overlay import (
    OverlayViolation,
    apply_overlays,
)

REPO = Path(__file__).resolve().parents[1]
V1 = REPO / "experiments" / "baseline_v1.yaml"


# ------------------------------------------------------------------ 9
def test_drift_gate_flags_a_moved_claim():
    c = Claim("roc_auc", published=0.845, tolerance=0.01)
    assert check_claim(c, 0.8452).status == "MATCH"
    assert check_claim(c, 0.90).status == "DRIFT"
    assert check_claim(c, None).status == "BLOCKED"


def test_drift_gate_respects_zero_tolerance():
    c = Claim("count", published=13, tolerance=0.0)
    assert check_claim(c, 13).status == "MATCH"
    assert check_claim(c, 12).status == "DRIFT"


def test_freeze_baseline_exits_nonzero_on_injected_drift(tmp_path):
    """End-to-end: corrupt a published value, the gate must fail the run."""
    spec = yaml.safe_load(V1.read_text())
    for e in spec["experiments"]:
        if e["id"] == "ueba_scenario1":
            for c in e["claims"]:
                if c["key"] == "roc_auc":
                    c["published"] = 0.5  # a value the system cannot produce
    bad = tmp_path / "drift.yaml"
    bad.write_text(yaml.safe_dump(spec, sort_keys=False))

    r = subprocess.run(
        [sys.executable, "scripts/freeze_baseline.py",
         "--manifest", str(bad), "--only", "ueba_scenario1",
         "--no-overlay", "--out", str(tmp_path / "out.json")],
        cwd=REPO, capture_output=True, text=True,
    )
    assert r.returncode == 1, f"gate did not fail:\n{r.stdout}\n{r.stderr}"
    assert "DRIFT" in r.stdout


def test_freeze_baseline_exits_zero_on_the_real_manifest(tmp_path):
    r = subprocess.run(
        [sys.executable, "scripts/freeze_baseline.py",
         "--only", "ueba_scenario1", "--out", str(tmp_path / "ok.json")],
        cwd=REPO, capture_output=True, text=True,
    )
    assert r.returncode == 0, f"clean manifest should pass:\n{r.stdout}\n{r.stderr}"


# ------------------------------------------------------------------ 10
def test_baseline_v1_is_unmodified_by_phase1():
    """v1 must still declare the ORIGINAL published values.

    Hard-coded here on purpose: these come from README/RESULTS, not from the
    code under test, so this fails if anyone edits the contract to fit a result.
    """
    spec = yaml.safe_load(V1.read_text())
    by_id = {e["id"]: e for e in spec["experiments"]}
    expected = {
        ("ueba_scenario1", "roc_auc"): 0.9988,
        ("ueba_scenario1", "pr_auc"): 0.868,
        ("fusion_scenario1", "top_recall_n"): 13,
        ("fusion_scenario1", "top_precision"): 0.217,
        ("ueba_scenario2", "roc_auc"): 0.9987,
        ("fusion_scenario2", "top_recall_n"): 31,
        ("ot_detection", "roc_auc"): 0.895,
        ("attribution_scenario1", "technique_accuracy_pct"): 92.3,
        ("adversarial_evasion", "roc_auc"): 0.915,
        ("cicids2017_benchmark", "macro_roc_auc"): 0.845,
        ("cicids2017_benchmark", "ddos_roc_auc"): 0.910,
        ("cicids2017_benchmark", "portscan_roc_auc"): 0.781,
    }
    for (eid, key), want in expected.items():
        claims = {c["key"]: c["published"] for c in by_id[eid]["claims"]}
        assert claims[key] == want, f"{eid}.{key} was changed: {claims[key]} != {want}"


def test_v1_still_declares_cicids_blocked_on_disk():
    """The overlay unblocks at RUNTIME; the immutable file itself is untouched."""
    spec = yaml.safe_load(V1.read_text())
    exp = next(e for e in spec["experiments"] if e["id"] == "cicids2017_benchmark")
    assert exp.get("status") == "blocked"


# ------------------------------------------------------------ overlay guards
def _spec():
    return yaml.safe_load(V1.read_text())


def test_overlay_can_unblock_without_touching_published_values():
    spec = _spec()
    before = {
        c["key"]: c["published"]
        for e in spec["experiments"] if e["id"] == "cicids2017_benchmark"
        for c in e["claims"]
    }
    ov = {
        "_path": "test",
        "overlay_for": spec["manifest"],
        "applies_to_manifest_version": spec["version"],
        "rules": [{"experiment_id": "cicids2017_benchmark", "set_status": "active",
                   "unblock_reason": "data present"}],
    }
    patched, applied = apply_overlays(spec, [ov])
    exp = next(e for e in patched["experiments"] if e["id"] == "cicids2017_benchmark")
    assert exp["status"] == "active"
    assert applied and applied[0]["experiment_id"] == "cicids2017_benchmark"
    after = {c["key"]: c["published"] for c in exp["claims"]}
    assert after == before


def test_overlay_cannot_change_a_published_value():
    spec = _spec()
    ov = {
        "_path": "evil",
        "rules": [{"experiment_id": "cicids2017_benchmark",
                   "set_status": "active",
                   "claims": [{"key": "macro_roc_auc", "published": 0.99}]}],
    }
    with pytest.raises(OverlayViolation) as ei:
        apply_overlays(spec, [ov])
    assert "disallowed key" in str(ei.value)


def test_overlay_cannot_change_a_tolerance_or_runner():
    spec = _spec()
    for bad in ({"tolerance": 1.0}, {"runner": "slate_section"}, {"args": {}}):
        ov = {"_path": "evil", "rules": [
            {"experiment_id": "cicids2017_benchmark", **bad}]}
        with pytest.raises(OverlayViolation):
            apply_overlays(spec, [ov])


def test_overlay_rejects_unknown_experiment():
    spec = _spec()
    ov = {"_path": "x", "rules": [{"experiment_id": "no_such_experiment",
                                   "set_status": "active"}]}
    with pytest.raises(OverlayViolation):
        apply_overlays(spec, [ov])


def test_overlay_rejects_wrong_manifest_version():
    spec = _spec()
    ov = {"_path": "x", "overlay_for": spec["manifest"],
          "applies_to_manifest_version": "v99",
          "rules": [{"experiment_id": "cicids2017_benchmark", "set_status": "active"}]}
    with pytest.raises(OverlayViolation):
        apply_overlays(spec, [ov])


def test_shipped_overlay_is_valid_and_only_unblocks_cicids():
    spec = _spec()
    from packages.evaluation.overlay import load_overlays

    ovs = load_overlays([REPO / "experiments" / "baseline_v1_overlay.yaml"])
    assert ovs, "shipped overlay should exist"
    patched, applied = apply_overlays(spec, ovs)
    assert {a["experiment_id"] for a in applied} == {"cicids2017_benchmark"}
    # every other experiment's status is untouched
    orig = {e["id"]: e.get("status") for e in spec["experiments"]}
    new = {e["id"]: e.get("status") for e in patched["experiments"]}
    for eid in orig:
        if eid != "cicids2017_benchmark":
            assert orig[eid] == new[eid]


# ------------------------------------------------------- evidence classes
def test_evidence_classes_cover_the_four_required_semantics():
    got = {e.value for e in EvidenceClass}
    assert got == {
        "recomputed", "artifact_derived", "external_blocked", "stochastic_distribution",
    }


def test_blocked_claim_is_labelled_external_blocked():
    c = Claim("x", 1.0, 0.0)
    assert check_claim(c, None).evidence == EvidenceClass.EXTERNAL_BLOCKED.value


def test_stochastic_claim_is_representable_as_a_distribution():
    """Schema capability for future live-agent metrics — mean, sd, n, not a
    fake deterministic point value."""
    c = Claim("agent_exact", published=0.80, tolerance=0.10,
              evidence=EvidenceClass.STOCHASTIC_DISTRIBUTION.value)
    obs = Observation.distribution([0.72, 0.81, 0.85, 0.78])
    r = check_claim(c, obs)
    assert r.status == "MATCH"
    assert r.observation.is_distribution
    d = r.observation.to_dict()
    assert d["n_runs"] == 4 and d["sd"] > 0 and d["min"] == 0.72 and d["max"] == 0.85
    assert r.evidence == "stochastic_distribution"


def test_artifact_derived_claims_are_labelled_in_the_manifest():
    spec = _spec()
    for eid in ("soar_coverage", "audit_chain", "mttd_scenario1"):
        e = next(x for x in spec["experiments"] if x["id"] == eid)
        assert e.get("artifact_derived") is True, f"{eid} should be artifact-derived"
