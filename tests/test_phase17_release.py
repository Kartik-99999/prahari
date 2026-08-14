#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 17 — architecture freeze and release-readiness tests.

A freeze that is only asserted in a document is worth nothing. These tests check
the freeze AGAINST THE CODE: that every declared parameter equals the live value,
that no REJECTED component has drifted into the shipped path, that the claim
matrix has not been quietly upgraded, and — with mutation controls — that each
guard actually fires when the thing it protects is broken.

Note that `test_release_status_is_blocked` asserts the UNCOMFORTABLE result. It
is supposed to. When REL-01 is fixed as a declared change, that test changes with
it; it must never be relaxed to make the freeze look finished.
"""

from __future__ import annotations

import importlib
import json
from pathlib import Path

import pytest

from packages.datasets.fingerprint import sha256_file
from packages.research.release import audit as AUD
from packages.research.release import config as CFG

_REPO_ROOT = Path(__file__).resolve().parents[1]
PHASE17 = _REPO_ROOT / "experiments" / "phase17"

ALLOWED_CLAIM_STATUS = {"SUPPORTED", "REFUTED", "UNVERIFIED", "BLOCKED",
                        "NOT_JUSTIFIED"}


def _report():
    rep = importlib.import_module("scripts.phase17_report") \
        if False else None  # scripts/ is not a package; load by path instead
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "phase17_report", _REPO_ROOT / "scripts" / "phase17_report.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


REPORT = _report()


# --------------------------------------------------------------------------
# 1. The declaration must match the live code, parameter by parameter.
# --------------------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(CFG.FROZEN_PARAMETERS))
def test_declared_parameter_matches_live_code(name):
    live = CFG.live_parameters()
    assert name in live, f"{name} is declared frozen but not read from services/"
    assert CFG.FROZEN_PARAMETERS[name]["value"] == live[name], (
        f"{name}: declared {CFG.FROZEN_PARAMETERS[name]['value']!r} but "
        f"services/ has {live[name]!r} — the freeze does not describe the code")


def test_parameter_verification_reports_match():
    assert CFG.verify_parameters()["match"] is True


def test_parameter_verification_detects_drift(monkeypatch):
    """MUTATION CONTROL: corrupt a declared value; the check must fail."""
    corrupted = dict(CFG.FROZEN_PARAMETERS)
    corrupted["TAU"] = {**corrupted["TAU"], "value": 0.5}
    monkeypatch.setattr(CFG, "FROZEN_PARAMETERS", corrupted)
    v = CFG.verify_parameters()
    assert v["match"] is False and "TAU" in v["mismatches"]


@pytest.mark.parametrize("name", sorted(CFG.FROZEN_PARAMETERS))
def test_every_parameter_names_its_source_file(name):
    src = CFG.FROZEN_PARAMETERS[name]["source"]
    assert src.startswith("services/") and (_REPO_ROOT / src).exists()


# --------------------------------------------------------------------------
# 2. Research must not have leaked into production.
# --------------------------------------------------------------------------

def test_no_research_import_in_services():
    r = AUD.scan_research_imports()
    assert r["clean"], f"research dependency imported by services/: {r['hits']}"


def test_research_import_scan_is_not_vacuous():
    """The scanner must actually be looking at production modules."""
    assert len(AUD.scan_research_imports()["checked"]) >= 5


def test_torch_is_not_a_production_dependency():
    assert AUD.torch_dependency()["status"] == "RESEARCH_ONLY"


@pytest.mark.parametrize("component,expected", [
    ("MLP-AE", "REJECTED"), ("GRU", "REJECTED"), ("LSTM", "REJECTED"),
    ("Transformer", "REJECTED"), ("GCN", "REJECTED"), ("anomaly-lift", "REJECTED"),
    ("E-ACTOR-INFRA", "DISABLED"), ("torch", "RESEARCH_ONLY"),
    ("M2 bounded evidence queue", "PRODUCTION"), ("C1 MAX_SPAN", "PRODUCTION"),
])
def test_component_matrix_classification(component, expected):
    assert CFG.COMPONENT_MATRIX[component].value == expected


def test_no_rejected_component_is_marked_production():
    rejected = {k for k, v in CFG.COMPONENT_MATRIX.items()
                if v is CFG.Status.REJECTED}
    prod = {k for k, v in CFG.COMPONENT_MATRIX.items()
            if v is CFG.Status.PRODUCTION}
    assert not (rejected & prod)


@pytest.mark.parametrize("name", ["fusion", "anomaly_lift", "gnn",
                                  "temporal_neural_models"])
def test_refuted_defaults_are_off(name):
    d = CFG.PRODUCTION_DEFAULTS[name]
    assert d["status"] is CFG.Status.REJECTED
    assert d["value"] in ("OFF", "RETIRED")
    assert d["evidence"], "a rejection must name the evidence that produced it"


def test_e_actor_infra_is_disabled_and_conditioned():
    d = CFG.PRODUCTION_DEFAULTS["e_actor_infra"]
    assert d["value"] == "OFF" and d["status"] is CFG.Status.DISABLED
    assert "authoritative" in d["condition"]


# --------------------------------------------------------------------------
# 3. The evidence layer must stay bounded.
# --------------------------------------------------------------------------

def test_m2_storage_is_bounded():
    s = AUD.scan_unbounded_storage()
    assert s["m2_bounded"] and s["m2_max_records"] > 0 and s["m2_max_age_days"] > 0


def test_m2_bounds_match_the_declared_contract():
    from packages.research.evidence import layer as EV
    assert EV.MAX_RECORDS == CFG.M2_CONTRACT["max_records"]["value"]
    assert EV.MAX_AGE_DAYS == CFG.M2_CONTRACT["max_age_days"]["value"]


def test_m2_bounds_are_declared_engineering_defaults_not_optimised():
    """Honesty check: these numbers were never empirically optimised."""
    for k in ("max_records", "max_age_days"):
        assert CFG.M2_CONTRACT[k]["basis"] == "ENGINEERING_DEFAULT"
        assert CFG.M2_CONTRACT[k]["empirically_optimised"] is False


def test_m1_is_recorded_as_unbounded():
    assert AUD.scan_unbounded_storage()["m1_bounded"] is False


# --------------------------------------------------------------------------
# 4. The selection-path finding — the release blocker itself.
# --------------------------------------------------------------------------

def test_selection_path_is_measured_from_the_shipped_file():
    s = AUD.selection_path()
    assert s["file"] == "services/graph/incidents.py"
    assert (_REPO_ROOT / s["file"]).exists()


def test_shipped_selector_matches_validated_selector():
    """Phase 17 asserted this was FALSE — that was REL-01, the release blocker.

    Phase 18 reconciled the production path, so the assertion inverts. The Phase
    17 finding is not erased: it was real, it blocked the release, and the audit
    below still fires REL-01 the moment fused_score returns to the selector.
    """
    s = AUD.selection_path()
    assert s["selects_on_fused_score"] is False
    assert s["raw_ueba_selector_present"] is True
    assert s["selector_fails_closed"] is True
    assert s["silent_fusion_fallback"] is False
    assert s["matches_validated_configuration"] is True


def test_audit_raises_no_rel01_after_reconciliation():
    assert "REL-01" not in {f["id"] for f in AUD.audit()["findings"]}


def test_audit_still_raises_rel01_if_fusion_returns(monkeypatch):
    """MUTATION CONTROL: REL-01 must be a live measurement, not a past verdict.

    Reintroduce the defect and the finding must come back with it — otherwise
    Phase 18 would merely have deleted the alarm rather than fixed the wiring.
    """
    broken = {**AUD.selection_path(),
              "selects_on_fused_score": True,
              "matches_validated_configuration": False}
    monkeypatch.setattr(AUD, "selection_path", lambda: broken)
    a = AUD.audit()
    f = next(x for x in a["findings"] if x["id"] == "REL-01")
    assert f["severity"] == "HIGH" and f["disposition"] == "RELEASE_BLOCKER"
    assert a["release_status"] == "RELEASE_BLOCKED"


def test_audit_clears_rel01_when_the_path_matches(monkeypatch):
    """PASSING CONTROL: retained from Phase 17, now the shipped state."""
    ok = {**AUD.selection_path(), "matches_validated_configuration": True}
    monkeypatch.setattr(AUD, "selection_path", lambda: ok)
    a = AUD.audit()
    assert "REL-01" not in {f["id"] for f in a["findings"]}
    assert a["release_status"] == "RELEASE_CANDIDATE"


def test_release_status_is_candidate():
    assert AUD.audit()["release_status"] == "RELEASE_CANDIDATE"


# --------------------------------------------------------------------------
# 5. Configuration hashing.
# --------------------------------------------------------------------------

def test_config_hash_is_deterministic():
    assert CFG.config_hash() == CFG.config_hash()


def test_config_hash_changes_when_the_configuration_changes(monkeypatch):
    """MUTATION CONTROL: a silent config edit must be visible in the hash."""
    before = CFG.config_hash()
    changed = dict(CFG.PRODUCTION_DEFAULTS)
    changed["fusion"] = {**changed["fusion"], "value": "ON"}
    monkeypatch.setattr(CFG, "PRODUCTION_DEFAULTS", changed)
    assert CFG.config_hash() != before


def test_production_config_is_json_serialisable():
    json.dumps(CFG.production_config(), default=str)


@pytest.mark.parametrize("sid", [f"S{i}" for i in range(1, 17)])
def test_security_invariant_is_declared(sid):
    assert CFG.SECURITY_INVARIANTS.get(sid)


# --------------------------------------------------------------------------
# 6. Phase artefacts and pre-registrations must still be intact.
# --------------------------------------------------------------------------

import importlib.util as _ilu  # noqa: E402

_spec = _ilu.spec_from_file_location(
    "phase17_freeze", _REPO_ROOT / "scripts" / "phase17_freeze.py")
FREEZE = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(FREEZE)


@pytest.mark.parametrize("name,rel", sorted(FREEZE.PHASE_ARTEFACTS.items()))
def test_phase_artefact_present(name, rel):
    assert (_REPO_ROOT / rel).exists(), f"{name} artefact missing: {rel}"


@pytest.mark.parametrize("prereg,lock", sorted(FREEZE.PREREG_LOCKS.items()))
def test_preregistration_hash_still_matches(prereg, lock):
    want = json.loads((_REPO_ROOT / lock).read_text())["sha256"]
    assert sha256_file(_REPO_ROOT / prereg) == want, (
        f"{prereg} changed after it was hash-locked")


def test_baseline_v1_still_declares_28_claims():
    """The immutable contract. 28 across 11 experiments, unchanged since Phase 0."""
    import yaml
    b = yaml.safe_load((_REPO_ROOT / "experiments" / "baseline_v1.yaml").read_text())
    assert b["version"] == "v1" and b["baseline_revision"] == "796adbf"
    assert sum(len(e.get("claims", [])) for e in b["experiments"]) == 28


# --------------------------------------------------------------------------
# 7. The final report must not overstate anything.
# --------------------------------------------------------------------------

@pytest.mark.parametrize("row", REPORT.CLAIM_MATRIX,
                         ids=[r[0] for r in REPORT.CLAIM_MATRIX])
def test_claim_status_is_in_the_allowed_vocabulary(row):
    assert row[3] in ALLOWED_CLAIM_STATUS


@pytest.mark.parametrize("row", [r for r in REPORT.CLAIM_MATRIX if r[2] == "TIER 0"],
                         ids=[r[0] for r in REPORT.CLAIM_MATRIX if r[2] == "TIER 0"])
def test_tier0_claim_is_never_called_generalization(row):
    """TIER 0 is synthetic. It may support a property; it never generalizes."""
    text = f"{row[0]} {row[6]}".lower()
    assert "generaliz" not in text and "external" not in text


@pytest.mark.parametrize("claim", ["C1 external generalization",
                                   "E-ACTOR-INFRA generalization",
                                   "OT topology generalization"])
def test_generalization_claims_remain_unverified(claim):
    row = next(r for r in REPORT.CLAIM_MATRIX if r[0] == claim)
    assert row[3] == "UNVERIFIED" and row[6] in ("do not claim", "keep OFF")


def test_independent_assembly_validation_is_blocked():
    row = next(r for r in REPORT.CLAIM_MATRIX
               if r[0] == "independent assembly validation")
    assert row[3] == "BLOCKED"


def test_baseline_v2_is_not_justified():
    row = next(r for r in REPORT.CLAIM_MATRIX if r[0] == "baseline-v2 promotion")
    assert row[3] == "NOT_JUSTIFIED"


def test_negative_results_survive_packaging():
    """Six refutations were found. Packaging must not shrink that number."""
    refuted = [r[0] for r in REPORT.CLAIM_MATRIX if r[3] == "REFUTED"]
    assert len(refuted) >= 6
    assert "fusion benefit" in refuted and "anomaly-lift benefit" in refuted


@pytest.mark.parametrize("rid", ["SEC-01", "SEC-02", "SEC-03", "SEC-04",
                                 "SEC-05", "REL-01"])
def test_residual_risk_is_recorded(rid):
    assert any(r[0] == rid for r in REPORT.RESIDUAL_RISKS)


def test_sec01_is_recorded_as_resolved_by_m2():
    r = next(x for x in REPORT.RESIDUAL_RISKS if x[0] == "SEC-01")
    assert r[3] == "RESOLVED" and "M2" in r[4]


def test_sec04_remains_open():
    r = next(x for x in REPORT.RESIDUAL_RISKS if x[0] == "SEC-04")
    assert r[3] == "OPEN"


def test_scalability_beyond_tested_limit_is_not_claimed():
    assert any("scalability beyond tested limits" in n for n in CFG.NOT_CLAIMED)
    assert max(e for e, *_ in REPORT.SCALE) == 10_000
    assert REPORT.SCALE_UNTESTED == ("100000", "1000000")


@pytest.mark.parametrize("phrase", [
    "universal OT detection", "autonomous SOC operation", "GNN superiority",
    "fusion superiority", "anomaly-lift superiority",
    "external incident-assembly generalization",
])
def test_explicitly_not_claimed(phrase):
    assert phrase in CFG.NOT_CLAIMED


def test_final_report_builds_and_reports_no_blocker():
    d = REPORT.build()
    assert d["release_status"] == "RELEASE_CANDIDATE"
    assert d["architecture_status"] == "ARCHITECTURE_FROZEN"
    assert d["next_action"] is None


def test_final_report_has_no_blockers():
    assert AUD.audit()["findings"] == []


# --------------------------------------------------------------------------
# 8. The freeze documents must exist and must carry the blocker.
# --------------------------------------------------------------------------

@pytest.mark.parametrize("doc", [
    "docs/architecture/PRAHARI_ARCHITECTURE_FREEZE.md",
    "docs/REPRODUCIBILITY.md",
    "docs/DEPLOYMENT.md",
    "docs/RELEASE_CHECKLIST.md",
    "docs/research/PRAHARI_FINAL_RESEARCH_REPORT.md",
    "docs/security/THREAT_MODEL.md",
])
def test_freeze_document_exists(doc):
    p = _REPO_ROOT / doc
    assert p.exists() and len(p.read_text()) > 500


@pytest.mark.parametrize("doc", [
    "docs/architecture/PRAHARI_ARCHITECTURE_FREEZE.md",
    "docs/DEPLOYMENT.md",
    "docs/RELEASE_CHECKLIST.md",
    "docs/research/PRAHARI_FINAL_RESEARCH_REPORT.md",
    "docs/security/THREAT_MODEL.md",
])
def test_document_discloses_the_release_blocker(doc):
    assert "REL-01" in (_REPO_ROOT / doc).read_text()


def test_deployment_guide_refuses_a_scalability_claim():
    t = (_REPO_ROOT / "docs" / "DEPLOYMENT.md").read_text()
    assert "10 000" in t and "No capacity claim is made beyond it" in t


def test_release_checklist_reflects_the_resolved_state():
    """Phase 17 asserted the checklist showed a FAILING fusion check.

    Phase 18 resolved REL-01, so the checklist now records the resolution and
    the evidence for it. The history is kept in the document, not the assertion.
    """
    t = (_REPO_ROOT / "docs" / "RELEASE_CHECKLIST.md").read_text()
    assert "RELEASE_CANDIDATE" in t
    assert "REL-01 RESOLVED" in t
    assert "byte-identical" in t


# --------------------------------------------------------------------------
# 9. Phase 17 changed nothing it was forbidden to change.
# --------------------------------------------------------------------------

@pytest.mark.parametrize("path", [
    "services/graph/incidents.py", "services/graph/fuse.py",
    "experiments/baseline_v1.yaml",
])
def test_protected_file_still_present_and_unmodified_by_this_phase(path):
    """Scoped to PHASE 17's own diff, not to HEAD.

    Phase 17 was a freeze and touched none of these. Phase 18 then changed
    services/graph/incidents.py deliberately, as a declared change with its own
    regression — diffing against HEAD would report that as a Phase 17 violation,
    which it is not. Both endpoints are fixed commits, so this stays a true
    statement about Phase 17 no matter what follows.
    """
    import subprocess
    assert (_REPO_ROOT / path).exists()
    r = subprocess.run(
        ["git", "diff", "--name-only",
         "sentinel-phase16-evidence-retention",
         "sentinel-phase17-architecture-freeze", "--", path],
        cwd=_REPO_ROOT, capture_output=True, text=True)
    assert not r.stdout.strip(), f"Phase 17 modified a protected file: {path}"


def test_phase17_declares_no_threshold_change():
    """A freeze may not tune. Every frozen value must equal the live value."""
    assert CFG.verify_parameters()["mismatches"] == {}
