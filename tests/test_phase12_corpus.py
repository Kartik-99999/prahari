#!/usr/bin/env python3
"""Phase 12 gates — the incident-response corpus contract.

The contract is only worth having if it FAILS loudly. Most gates here are
negative: they assert that a malformed corpus, an overclaimed tier, a
placeholder actor or a leaked label raises rather than being tolerated.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from packages.research.corpus import synthetic as SYN  # noqa: E402
from packages.research.corpus.capabilities import (  # noqa: E402
    CAPABILITIES,
    CLAIM_REQUIREMENTS,
    CapabilityMatrix,
    Flag,
    build_registry,
)
from packages.research.corpus.provenance import (  # noqa: E402
    AnnotationProvenance,
    AnnotationSource,
    CorpusProvenance,
    LicenceStatus,
    Tier,
    assert_not_overclaimed,
)
from packages.research.corpus.schema import (  # noqa: E402
    ActorStatus,
    Campaign,
    Confidence,
    Entity,
    EntityType,
    GroundTruth,
    Incident,
    IREvent,
    SchemaViolation,
    actor_state_of_set,
    normalise_actor,
)
from packages.research.corpus.validation import (  # noqa: E402
    LABEL_SYMBOLS,
    LabelLeakage,
    assert_module_label_free,
    canonicalise,
    corpus_fingerprint,
    validate_events,
    validate_ground_truth,
)

OUT = _ROOT / "experiments" / "phase12"
T0 = datetime(2026, 1, 1)
DAY = timedelta(days=1)


def _artifact(n):
    p = OUT / n
    if not p.exists():
        pytest.skip(f"{n} not generated")
    return json.loads(p.read_text())


def ev(eid="E1", actor="alice", **kw):
    return IREvent.build(eid, kw.pop("ts", T0), kw.pop("event_type", "logon"),
                         actor=actor, **kw)


# --------------------------------------------------------------------------
# A. ACTOR SEMANTICS
# --------------------------------------------------------------------------
@pytest.mark.parametrize("value,status", [
    ("alice", ActorStatus.KNOWN), ("  alice ", ActorStatus.KNOWN),
    (None, ActorStatus.MISSING), (float("nan"), ActorStatus.MISSING),
    ("", ActorStatus.MISSING), ("   ", ActorStatus.MISSING),
    ("unknown", ActorStatus.UNKNOWN), ("UNKNOWN", ActorStatus.UNKNOWN),
    ("N/A", ActorStatus.UNKNOWN), ("null", ActorStatus.UNKNOWN),
    ("none", ActorStatus.UNKNOWN), ("-", ActorStatus.UNKNOWN),
    ("?", ActorStatus.UNKNOWN), ("undefined", ActorStatus.UNKNOWN),
])
def test_actor_normalisation(value, status):
    st, val = normalise_actor(value)
    assert st == status.value
    assert (val is not None) == (status is ActorStatus.KNOWN)


def test_actor_value_is_stripped_when_known():
    assert normalise_actor("  alice  ") == (ActorStatus.KNOWN.value, "alice")


def test_actor_state_of_set_detects_conflict():
    assert actor_state_of_set(["alice", "bob"]) == ActorStatus.CONFLICTING.value
    assert actor_state_of_set(["alice", "alice"]) == ActorStatus.KNOWN.value
    assert actor_state_of_set([None, None]) == ActorStatus.MISSING.value
    assert actor_state_of_set(["unknown", None]) == ActorStatus.UNKNOWN.value
    assert actor_state_of_set(["unknown", "alice"]) == ActorStatus.KNOWN.value


def test_known_actor_requires_a_value():
    with pytest.raises(SchemaViolation):
        IREvent("E", T0, "logon", ActorStatus.KNOWN.value, None)


def test_placeholder_actor_may_not_carry_a_value():
    with pytest.raises(SchemaViolation):
        IREvent("E", T0, "logon", ActorStatus.UNKNOWN.value, "unknown")


def test_missing_actor_may_not_carry_a_value():
    with pytest.raises(SchemaViolation):
        IREvent("E", T0, "logon", ActorStatus.MISSING.value, "alice")


# --------------------------------------------------------------------------
# B. EVENT SCHEMA
# --------------------------------------------------------------------------
def test_event_requires_a_real_datetime():
    with pytest.raises(SchemaViolation) as e:
        IREvent.build("E", 12345, "logon", actor="alice")
    assert "row order" in str(e.value)


def test_event_requires_id_and_type():
    with pytest.raises(SchemaViolation):
        IREvent.build("", T0, "logon", actor="alice")
    with pytest.raises(SchemaViolation):
        IREvent.build("E", T0, "", actor="alice")


def test_event_carries_no_label_field():
    e = ev()
    for sym in LABEL_SYMBOLS:
        assert not hasattr(e, sym), sym


def test_event_serialises_without_labels():
    d = ev().to_dict()
    assert not (set(d) & LABEL_SYMBOLS)


def test_invalid_actor_status_is_rejected():
    with pytest.raises(SchemaViolation):
        IREvent("E", T0, "logon", "PROBABLY_ALICE", None)


# --------------------------------------------------------------------------
# C. ENTITY CONTRACT
# --------------------------------------------------------------------------
def test_entity_requires_type_id_and_source():
    with pytest.raises(SchemaViolation):
        Entity("", EntityType.HOST, "s")
    with pytest.raises(SchemaViolation):
        Entity("h", EntityType.HOST, "")
    with pytest.raises(SchemaViolation):
        Entity("h", "HOST", "s")


def test_infrastructure_vs_principal_typing():
    assert Entity("SRV", EntityType.HOST, "s").is_infrastructure
    assert Entity("10.0.0.1", EntityType.IP, "s").is_infrastructure
    assert Entity("PLC1", EntityType.PLC, "s").is_infrastructure
    assert not Entity("alice", EntityType.USER, "s").is_infrastructure


def test_event_exposes_only_infrastructure_entities():
    e = ev(entities=(Entity("SRV", EntityType.HOST, "s"),
                     Entity("alice", EntityType.USER, "s")))
    assert [x.entity_id for x in e.infrastructure] == ["SRV"]


# --------------------------------------------------------------------------
# D. CAMPAIGN / INCIDENT CONTRACT
# --------------------------------------------------------------------------
def _camp(**kw):
    d = dict(campaign_id="A", campaign_start=T0, campaign_end=T0 + DAY,
             campaign_source="src", confidence=Confidence.GOLD,
             annotation_method="declared")
    d.update(kw)
    return Campaign(**d)


def test_campaign_requires_source_and_method():
    with pytest.raises(SchemaViolation):
        _camp(campaign_source="")
    with pytest.raises(SchemaViolation):
        _camp(annotation_method="")


def test_campaign_rejects_inverted_interval():
    with pytest.raises(SchemaViolation):
        _camp(campaign_end=T0 - DAY)


def test_campaign_requires_a_confidence_level():
    with pytest.raises(SchemaViolation):
        _camp(confidence="GOLD")


def test_incident_rejects_empty_or_duplicate_members():
    with pytest.raises(SchemaViolation):
        Incident("I", "A", (), T0, T0, "src", Confidence.GOLD)
    with pytest.raises(SchemaViolation):
        Incident("I", "A", ("E1", "E1"), T0, T0, "src", Confidence.GOLD)


def test_incident_purity_is_not_100_percent_by_construction():
    """An incident may legitimately contain benign context."""
    inc = Incident("I", "A", ("m1", "b1"), T0, T0 + DAY, "analyst",
                   Confidence.SILVER)
    assert len(inc.event_ids) == 2


def test_mixed_confidence_levels_are_rejected():
    gt = GroundTruth(frozenset({"m1"}),
                     (_camp(), _camp(campaign_id="B", confidence=Confidence.BRONZE)))
    with pytest.raises(SchemaViolation) as e:
        gt.assert_single_confidence()
    assert "mixed annotation confidence" in str(e.value)


# --------------------------------------------------------------------------
# E. ANNOTATION PROVENANCE
# --------------------------------------------------------------------------
def test_derived_labels_cannot_be_gold():
    with pytest.raises(SchemaViolation):
        AnnotationProvenance("x", AnnotationSource.DERIVED, T0, "heuristic",
                             Confidence.GOLD)


def test_purple_team_may_be_gold():
    p = AnnotationProvenance("team", AnnotationSource.PURPLE_TEAM, T0,
                             "exercise log", Confidence.GOLD)
    assert p.confidence is Confidence.GOLD


def test_annotation_requires_producer_and_method():
    with pytest.raises(SchemaViolation):
        AnnotationProvenance("", AnnotationSource.VENDOR, T0, "m", Confidence.SILVER)
    with pytest.raises(SchemaViolation):
        AnnotationProvenance("v", AnnotationSource.VENDOR, T0, "", Confidence.SILVER)


# --------------------------------------------------------------------------
# F. TIERS AND OVERCLAIMING
# --------------------------------------------------------------------------
def _prov(tier=Tier.TIER_0_SYNTHETIC, licence=LicenceStatus.OPEN):
    return CorpusProvenance("c", tier, "src", licence, "generated", T0)


def test_tier0_is_never_external_evidence():
    assert _prov().is_external_evidence is False
    assert _prov(Tier.TIER_1_CONTROLLED).is_external_evidence is False
    assert _prov(Tier.TIER_2_PUBLIC_REAL).is_external_evidence is True


@pytest.mark.parametrize("claim", [
    "external validation of C1", "independent validation",
    "generalization to production", "operational validation",
])
def test_tier0_cannot_support_generalization_claims(claim):
    with pytest.raises(SchemaViolation):
        assert_not_overclaimed(_prov(), claim)


def test_tier1_cannot_claim_operational_validation():
    with pytest.raises(SchemaViolation):
        assert_not_overclaimed(_prov(Tier.TIER_1_CONTROLLED),
                               "operational validation of assembly")


def test_tier2_may_claim_external_validation():
    assert_not_overclaimed(_prov(Tier.TIER_2_PUBLIC_REAL), "external validation")


def test_tier0_may_claim_regression_testing():
    assert_not_overclaimed(_prov(), "regression testing of assembly invariants")


def test_unknown_licence_is_blocked_not_assumed_fine():
    assert _prov(licence=LicenceStatus.UNKNOWN).usable is False
    assert _prov(licence=LicenceStatus.BLOCKED).usable is False
    assert _prov(licence=LicenceStatus.RESEARCH_ONLY).usable is True


def test_provenance_requires_reproducible_acquisition():
    with pytest.raises(SchemaViolation):
        CorpusProvenance("c", Tier.TIER_0_SYNTHETIC, "s", LicenceStatus.OPEN, "", T0)


# --------------------------------------------------------------------------
# G. CAPABILITIES AND BLOCKERS
# --------------------------------------------------------------------------
def test_capability_matrix_defaults_to_unknown():
    m = CapabilityMatrix("x")
    assert set(m.flags) == set(CAPABILITIES)
    assert all(f is Flag.UNKNOWN for f in m.flags.values())


def test_partial_counts_as_missing_for_a_claim():
    m = CapabilityMatrix("x")
    for c in CLAIM_REQUIREMENTS["c1_max_span"]:
        m.set(c, Flag.PARTIAL)
    ok, missing = m.satisfies("c1_max_span")
    assert ok is False and set(missing) == set(CLAIM_REQUIREMENTS["c1_max_span"])


def test_claim_is_supported_only_when_all_requirements_available():
    m = CapabilityMatrix("x")
    for c in CLAIM_REQUIREMENTS["e_actor_infra"]:
        m.set(c, Flag.AVAILABLE)
    assert m.satisfies("e_actor_infra")[0] is True
    m.set("actors", Flag.UNAVAILABLE)
    ok, missing = m.satisfies("e_actor_infra")
    assert ok is False and "actors" in missing


def test_unknown_capability_name_is_rejected():
    with pytest.raises(KeyError):
        CapabilityMatrix("x").set("vibes", Flag.AVAILABLE)


def test_blocker_registry_is_derived_from_the_matrices():
    m = CapabilityMatrix("d1")
    for c in CAPABILITIES:
        m.set(c, Flag.AVAILABLE)
    assert build_registry({"d1": m}) == []
    m.set("actors", Flag.UNAVAILABLE)
    blockers = build_registry({"d1": m})
    assert [b.blocker_id for b in blockers] == ["B1:d1"]
    assert blockers[0].possible_resolution


# --------------------------------------------------------------------------
# H. VALIDATION AND FINGERPRINTS
# --------------------------------------------------------------------------
def test_duplicate_event_ids_are_rejected():
    with pytest.raises(SchemaViolation):
        validate_events([ev("E1"), ev("E1")])


def test_empty_corpus_is_rejected():
    with pytest.raises(SchemaViolation):
        validate_events([])


def test_ground_truth_cannot_reference_unknown_events():
    with pytest.raises(SchemaViolation):
        validate_ground_truth(GroundTruth(frozenset({"ghost"})), [ev("E1")])


def test_incident_cannot_reference_unknown_events():
    gt = GroundTruth(frozenset(), (_camp(),),
                     (Incident("I", "A", ("ghost",), T0, T0, "s", Confidence.GOLD),))
    with pytest.raises(SchemaViolation):
        validate_ground_truth(gt, [ev("E1")])


def test_incident_cannot_reference_undeclared_campaign():
    gt = GroundTruth(frozenset({"E1"}), (),
                     (Incident("I", "GHOST", ("E1",), T0, T0, "s", Confidence.GOLD),))
    with pytest.raises(SchemaViolation):
        validate_ground_truth(gt, [ev("E1")])


def test_canonicalisation_is_content_derived_and_stable():
    a, b = ev("E2", ts=T0 + DAY), ev("E1", ts=T0)
    assert [e.event_id for e in canonicalise([a, b])] == ["E1", "E2"]
    assert canonicalise([a, b]) == canonicalise([b, a])


def test_fingerprint_separates_events_from_ground_truth():
    events = [ev("E1"), ev("E2", ts=T0 + DAY)]
    gt = GroundTruth(frozenset({"E1"}))
    fp = corpus_fingerprint(events, gt)
    assert len(fp["events_sha256"]) == 64
    assert fp["events_sha256"] != fp["ground_truth_sha256"]
    assert corpus_fingerprint(events)["events_sha256"] == fp["events_sha256"]


def test_fingerprint_is_order_invariant():
    a, b = ev("E1"), ev("E2", ts=T0 + DAY)
    assert corpus_fingerprint([a, b]) == corpus_fingerprint([b, a])


# --------------------------------------------------------------------------
# I. LABEL LEAKAGE
# --------------------------------------------------------------------------
def test_assembly_modules_never_name_a_label_symbol():
    for rel in ("packages/research/assembly/invariants.py",
                "packages/research/assembly/stage1/edges.py"):
        assert_module_label_free(_ROOT / rel)


def test_the_leakage_guard_actually_fires(tmp_path):
    bad = tmp_path / "bad.py"
    bad.write_text("def f(campaign_id):\n    return campaign_id\n")
    with pytest.raises(LabelLeakage):
        assert_module_label_free(bad)


def test_the_leakage_guard_catches_string_literals(tmp_path):
    bad = tmp_path / "bad2.py"
    bad.write_text("KEY = 'campaign_id'\n")
    with pytest.raises(LabelLeakage):
        assert_module_label_free(bad)


# --------------------------------------------------------------------------
# J. SYNTHETIC CORPUS
# --------------------------------------------------------------------------
def test_all_twenty_five_scenarios_are_declared():
    assert len(SYN.SCENARIOS) == 25
    for sid, spec in SYN.SCENARIOS.items():
        assert spec.description and spec.tests and spec.events


def test_every_scenario_renders_and_validates():
    for sid, spec in SYN.SCENARIOS.items():
        corpus, gt = SYN.render(spec)
        validate_events(corpus.events)
        vg = validate_ground_truth(gt, corpus.events)
        assert vg["n_campaigns"] == spec.expected_campaigns, sid


def test_rendering_is_deterministic():
    for sid in list(SYN.SCENARIOS)[:6]:
        a, ga = SYN.render(SYN.SCENARIOS[sid])
        b, gb = SYN.render(SYN.SCENARIOS[sid])
        assert corpus_fingerprint(a.events, ga) == corpus_fingerprint(b.events, gb)


def test_every_synthetic_corpus_is_tier_zero():
    for sid, spec in SYN.SCENARIOS.items():
        corpus, _ = SYN.render(spec)
        assert corpus.provenance.tier is Tier.TIER_0_SYNTHETIC, sid
        assert corpus.provenance.is_external_evidence is False


def test_synthetic_events_carry_no_campaign_information():
    corpus, gt = SYN.render(SYN.SCENARIOS["S05_shared_host_disjoint_actors"])
    for e in corpus.events:
        d = e.to_dict()
        assert not (set(d) & LABEL_SYMBOLS)
        assert not any(v in ("A", "B") for v in [d.get("event_subtype")])
    assert set(gt.campaign_of.values()) == {"A", "B"}


def test_shared_host_scenario_has_disjoint_actors():
    _c, gt = SYN.render(SYN.SCENARIOS["S05_shared_host_disjoint_actors"])
    corpus, _ = SYN.render(SYN.SCENARIOS["S05_shared_host_disjoint_actors"])
    by_campaign = {}
    for e in corpus.events:
        cid = gt.campaign_of.get(e.event_id)
        if cid:
            by_campaign.setdefault(cid, set()).add(e.actor_value)
    assert len(by_campaign) == 2
    assert not set.intersection(*by_campaign.values()), "actors must be disjoint"


def test_missing_actor_scenario_actually_has_missing_actors():
    corpus, _ = SYN.render(SYN.SCENARIOS["S14_actor_missing"])
    states = {e.actor_status for e in corpus.events}
    assert ActorStatus.MISSING.value in states


def test_unknown_actor_scenario_actually_has_placeholders():
    corpus, _ = SYN.render(SYN.SCENARIOS["S15_actor_unknown_placeholder"])
    states = {e.actor_status for e in corpus.events}
    assert ActorStatus.UNKNOWN.value in states
    for e in corpus.events:
        if e.actor_status == ActorStatus.UNKNOWN.value:
            assert e.actor_value is None


def test_conflict_scenario_has_two_actors_in_one_campaign():
    corpus, gt = SYN.render(SYN.SCENARIOS["S16_actor_conflict"])
    actors = [e.actor_value for e in corpus.events
              if e.event_id in gt.campaign_of]
    assert actor_state_of_set(actors) == ActorStatus.CONFLICTING.value


def test_transitive_chain_spans_beyond_the_campaign_window():
    corpus, _ = SYN.render(SYN.SCENARIOS["S18_transitive_chain"])
    times = [e.timestamp for e in corpus.events]
    assert (max(times) - min(times)).days > 30


def test_benign_only_component_scenario_has_benign_events():
    corpus, gt = SYN.render(SYN.SCENARIOS["S23_benign_only_component"])
    benign = [e for e in corpus.events if e.event_id not in gt.malicious_event_ids]
    assert benign


def test_multi_campaign_scenarios_declare_multiple_campaigns():
    for sid in ("S03_three_campaigns", "S25_multi_campaign_shared_infra"):
        _c, gt = SYN.render(SYN.SCENARIOS[sid])
        assert len(gt.campaigns) == 3, sid


def test_synthetic_ground_truth_is_all_gold_and_single_level():
    for sid, spec in SYN.SCENARIOS.items():
        _c, gt = SYN.render(spec)
        gt.assert_single_confidence()


# --------------------------------------------------------------------------
# K. ARTIFACT AND POLICY GATES
# --------------------------------------------------------------------------
def test_inventory_shows_no_dataset_supports_external_assembly():
    inv = _artifact("inventory.json")
    assert inv["verdict"]["public_incident_corpus"] == \
        "PUBLIC_INCIDENT_CORPUS_UNAVAILABLE"
    assert inv["verdict"]["external_assembly_capable_datasets"] == []


def test_no_external_dataset_declares_actors():
    inv = _artifact("inventory.json")
    for name, m in inv["capability_matrices"].items():
        if name.startswith(("cicids", "ton_iot", "hai")):
            assert m["flags"]["actors"] != "AVAILABLE", name


def test_synthetic_corpus_is_never_marked_independent():
    inv = _artifact("inventory.json")
    for name in ("prahari.scenarios", "phase12.synthetic_ir"):
        m = inv["capability_matrices"][name]
        assert m["flags"]["independent_provenance"] == "UNAVAILABLE", name
        assert m["claims"]["external_validation"]["supported"] is False


def test_blocker_registry_is_populated_and_actionable():
    inv = _artifact("inventory.json")
    assert len(inv["blockers"]) >= 12
    for b in inv["blockers"]:
        assert b["why_it_matters"] and b["possible_resolution"]
        assert b["status"] == "OPEN"


def test_baseline_v2_remains_not_justified():
    inv = _artifact("inventory.json")
    assert inv["verdict"]["baseline_v2"] == "NOT_JUSTIFIED"


def test_independent_ot_assembly_remains_an_open_requirement():
    inv = _artifact("inventory.json")
    assert inv["verdict"]["independent_ot_assembly_validation"] == "OPEN_REQUIREMENT"


def test_corpus_validation_recorded_no_contract_violations():
    val = _artifact("corpus_validation.json")
    assert val["contract_violations"] == []
    assert val["label_leakage"] == []
    assert val["tier_overclaim_rejected"] is True
    assert val["n_scenarios"] == 25


def test_preregistration_hash_is_locked_and_still_matches():
    from packages.datasets.fingerprint import sha256_file

    lock = _artifact("preregistration.lock.json")
    prereg = _ROOT / "experiments" / "phase13_preregistration.yaml"
    assert prereg.exists(), "the pre-registration must exist before Phase 13"
    assert sha256_file(prereg) == lock["sha256"], (
        "phase13_preregistration.yaml changed after being locked; amendments "
        "must be NEW files, never edits")


def test_preregistration_declares_all_six_hypotheses():
    text = (_ROOT / "experiments" / "phase13_preregistration.yaml").read_text()
    for h in ("H1", "H2", "H3", "H4", "H5", "H6"):
        assert f"id: {h}" in text, h
    assert "ROC-AUC is secondary" in text
    assert "UNDERPOWERED" in text
    assert "baseline_v2: NOT_JUSTIFIED" in text


def test_baseline_v1_untouched():
    # Scoped to this phase's OWN diff (base -> this phase's branch tip), not to
    # HEAD. Diffing HEAD made the guard blame this phase for a protected-file
    # change made by a LATER phase — Phase 18 deliberately changed
    # services/graph/incidents.py to resolve REL-01, and tripped seven of these
    # at once. Both endpoints are now fixed commits, so this asserts the
    # historical fact it always meant and stays true regardless of what follows.
    r = subprocess.run(["git", "diff", "--exit-code",
                        "sentinel-phase11-external-validation",
                        "sentinel-phase12-incident-corpus", "--",
                        "experiments/baseline_v1.yaml"],
                       cwd=_ROOT, capture_output=True, text=True)
    if "unknown revision" in r.stderr:
        pytest.skip("phase 11 branch unavailable")
    assert r.returncode == 0, r.stdout


def test_services_and_dataset_layer_unmodified():
    # Scoped to this phase's OWN diff (base -> this phase's branch tip), not to
    # HEAD. Diffing HEAD made the guard blame this phase for a protected-file
    # change made by a LATER phase — Phase 18 deliberately changed
    # services/graph/incidents.py to resolve REL-01, and tripped seven of these
    # at once. Both endpoints are now fixed commits, so this asserts the
    # historical fact it always meant and stays true regardless of what follows.
    r = subprocess.run(["git", "diff", "--name-only",
                        "sentinel-phase11-external-validation",
                        "sentinel-phase12-incident-corpus", "--",
                        "services/", "packages/datasets/"],
                       cwd=_ROOT, capture_output=True, text=True)
    if "unknown revision" in r.stderr:
        pytest.skip("phase 11 branch unavailable")
    assert r.stdout.strip() == "", f"modified: {r.stdout}"
