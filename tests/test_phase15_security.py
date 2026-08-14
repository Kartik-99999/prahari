#!/usr/bin/env python3
"""Phase 15 gates — adversarial security validation.

Two kinds of gate: security invariants that must hold under every attack, and
mutation gates proving each invariant would NOTICE a corrupted implementation.
An invariant that has never failed is an untested assertion, not evidence.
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
from packages.research.corpus.schema import (  # noqa: E402
    ActorStatus,
    Entity,
    EntityType,
    IREvent,
    SchemaViolation,
    normalise_actor,
)
from packages.research.evaluation import harness as H  # noqa: E402
from packages.research.evaluation import measures as MEAS  # noqa: E402
from packages.research.security import invariants as INV  # noqa: E402
from packages.research.security import mutations as MUT  # noqa: E402
from packages.research.security import provenance as PROV  # noqa: E402
from packages.research.security import resource_tests as RES  # noqa: E402
from packages.research.security import threats as TH  # noqa: E402

OUT = _ROOT / "experiments" / "phase15"
T0 = datetime(2026, 1, 1)
TARGET = "S05_shared_host_disjoint_actors"


def _artifact(n):
    p = OUT / n
    if not p.exists():
        pytest.skip(f"{n} not generated")
    return json.loads(p.read_text())


def _corpus(sid=TARGET):
    return SYN.render(SYN.SCENARIOS[sid])


def _run(corpus, arm_idx=2):
    return H.run_arm(corpus, H.ARMS[arm_idx])


# --------------------------------------------------------------------------
# A. THREAT MODEL COMPLETENESS
# --------------------------------------------------------------------------
def test_all_eighteen_capabilities_declared():
    assert set(TH.T_CAPABILITIES) == {f"T{i}" for i in range(1, 19)}


def test_every_attack_cites_a_declared_capability():
    for a in TH.battery():
        assert a.capabilities
        for c in a.capabilities:
            assert c in TH.T_CAPABILITIES, (a.attack_id, c)


def test_every_attack_has_a_description_and_expectation():
    for a in TH.battery():
        assert a.description and a.expectation, a.attack_id


def test_battery_covers_every_declared_attack_family():
    fams = {a.family for a in TH.battery()}
    for f in ("D1_timestamp", "D2_duplication", "D3_replay", "D4_reordering",
              "D5_entity_spoof", "D6_actor_spoof", "D8_benign_bridge",
              "D9_malicious_bridge", "G_hub", "D_removal"):
        assert f in fams, f


def test_threat_model_document_exists_and_names_the_limitations():
    text = (_ROOT / "docs" / "security" / "THREAT_MODEL.md").read_text().lower()
    for needle in ("l1", "l2", "l3", "l4", "l5", "trust boundaries",
                   "unauthenticated", "adversar"):
        assert needle in text, needle


def test_twelve_invariants_declared():
    assert set(INV.INVARIANTS) == {f"S{i}" for i in range(1, 13)}


# --------------------------------------------------------------------------
# B. ATTACKS ARE PURE TRANSFORMS
# --------------------------------------------------------------------------
def test_attacks_do_not_mutate_the_original_corpus():
    corpus, _ = _corpus()
    before = [e.to_dict() for e in corpus.events]
    for a in TH.battery():
        try:
            a.transform(corpus)
        except Exception:                                   # noqa: BLE001
            pass
    assert [e.to_dict() for e in corpus.events] == before


def test_attacks_never_touch_ground_truth():
    import inspect

    src = inspect.getsource(TH)
    for bad in ("campaign_of", "malicious_event_ids", "ground_truth"):
        assert bad not in src, bad


@pytest.mark.parametrize("attack", [a for a in TH.battery()],
                         ids=lambda a: a.attack_id)
def test_every_attack_produces_a_valid_corpus(attack):
    from packages.research.corpus.validation import validate_events

    corpus, _ = _corpus()
    out = attack.transform(corpus)
    validate_events(out.events)


# --------------------------------------------------------------------------
# C. S1 — LABEL ISOLATION UNDER ATTACK
# --------------------------------------------------------------------------
def test_s1_holds_on_every_attack():
    corpus, _ = _corpus()
    for a in TH.battery():
        c = a.transform(corpus)
        run = _run(c)
        assert INV.s1_no_label_consumption(c, run).holds, a.attack_id


def test_s1_detects_a_label_shaped_entity():
    corpus, _ = _corpus()
    poisoned = TH.spoof_entity(EntityType.HOST, "campaign_id")(corpus)
    run = _run(poisoned)
    v = INV.s1_no_label_consumption(poisoned, run)
    assert v.holds is False, "an entity literally named campaign_id must be flagged"


def test_label_injection_into_entities_changes_nothing_semantically():
    """Injected label-shaped strings are opaque values, not labels."""
    corpus, gt = _corpus()
    inj = TH.spoof_entity(EntityType.HOST, "attack_label")(corpus)
    run = _run(inj)
    assert all("campaign" not in str(v) for v in run["inputs"].user_of.values() if v)


# --------------------------------------------------------------------------
# D. S2 — DETERMINISM UNDER ADVERSARIAL REORDERING
# --------------------------------------------------------------------------
@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5])
def test_reordering_does_not_change_output(seed):
    corpus, _ = _corpus()
    base = INV.signature(_run(corpus))
    assert INV.signature(_run(TH.reorder(seed)(corpus))) == base


def test_s2_across_all_arms_and_targets():
    for sid in (TARGET, "S18_transitive_chain", "S25_multi_campaign_shared_infra"):
        corpus, _ = _corpus(sid)
        for i in range(3):
            sigs = [INV.signature(_run(corpus, i))]
            sigs += [INV.signature(_run(TH.reorder(s)(corpus), i))
                     for s in (1, 2, 3)]
            assert INV.s2_order_invariance(sigs).holds, f"{sid}/{i}"


def test_s2_detects_non_determinism():
    assert INV.s2_order_invariance(["a", "b"]).holds is False


def test_repeated_runs_are_identical():
    corpus, _ = _corpus()
    assert INV.signature(_run(corpus)) == INV.signature(_run(corpus))


# --------------------------------------------------------------------------
# E. S3 — FAIL CLOSED
# --------------------------------------------------------------------------
@pytest.mark.parametrize("bad_id", ["", "   ", "\t\n"])
def test_blank_event_ids_are_rejected(bad_id):
    with pytest.raises(SchemaViolation):
        IREvent.build(bad_id, T0, "logon", actor="alice")


@pytest.mark.parametrize("bad_ts", [1735689600, "2026-01-01", None,
                                    float("nan"), 3.14])
def test_non_datetime_timestamps_are_rejected(bad_ts):
    with pytest.raises(SchemaViolation):
        IREvent.build("E", bad_ts, "logon", actor="alice")


@pytest.mark.parametrize("bad", [float("inf"), float("-inf"), float("nan")])
def test_non_finite_actor_never_becomes_an_identity(bad):
    """float('inf') must not be stringified into a phantom principal."""
    status, value = normalise_actor(bad)
    assert status == ActorStatus.MISSING.value
    assert value is None


def test_finite_numeric_actor_is_still_usable():
    """The fix must not reject a legitimate numeric account id."""
    status, value = normalise_actor(1234)
    assert status == ActorStatus.KNOWN.value and value == "1234"


def test_invalid_entity_type_is_rejected():
    with pytest.raises(SchemaViolation):
        Entity("H", "HOST", "src")


def test_entity_without_source_is_rejected():
    with pytest.raises(SchemaViolation):
        Entity("H", EntityType.HOST, "")


def test_duplicate_event_ids_are_rejected():
    from packages.research.corpus.validation import validate_events

    e = IREvent.build("E1", T0, "logon", actor="alice")
    with pytest.raises(SchemaViolation):
        validate_events([e, e])


def test_malformed_battery_reports_every_case():
    b = MUT.malformed_battery()
    assert len(b) >= 18
    for r in b:
        assert r["outcome"] in (MUT.REJECTED, MUT.QUARANTINED, MUT.ACCEPTED)
        assert r["detail"]


def test_s3_detects_a_silently_accepted_case():
    v = INV.s3_fail_closed({"x": {"outcome": MUT.ACCEPTED}})
    assert v.holds is False


# --------------------------------------------------------------------------
# F. S4 — ACTOR SEMANTICS UNDER SPOOFING
# --------------------------------------------------------------------------
@pytest.mark.parametrize("token", ["unknown", "UNKNOWN", "n/a", "null", "none",
                                   "-", "?", "unset", "undefined", ""])
def test_placeholder_actors_never_become_identities(token):
    status, value = normalise_actor(token)
    assert value is None
    assert status in (ActorStatus.UNKNOWN.value, ActorStatus.MISSING.value)


def test_actor_spoofing_to_placeholder_keeps_s4():
    corpus, _ = _corpus()
    c = TH.spoof_actor("unknown")(corpus)
    run = _run(c)
    assert INV.s4_unknown_actor_never_known(c, run).holds


def test_actor_removal_keeps_s4():
    corpus, _ = _corpus()
    c = TH.spoof_actor(None)(corpus)
    run = _run(c)
    assert INV.s4_unknown_actor_never_known(c, run).holds


def test_placeholder_actor_never_triggers_suppression():
    from packages.research.assembly.stage1 import edges as S1

    fan = {"SRV": {"alice", "bob"}}
    for token in ("unknown", "n/a", None, "", "-"):
        assert S1.suppressed_reason(frozenset({("host", "SRV")}),
                                    S1._actor(token), S1._actor("bob"),
                                    fan, S1.ACTOR_INFRA) is None, token


def test_s4_holds_on_every_attack():
    corpus, _ = _corpus()
    for a in TH.battery():
        c = a.transform(corpus)
        assert INV.s4_unknown_actor_never_known(c, _run(c)).holds, a.attack_id


# --------------------------------------------------------------------------
# G. S5 — MAX_SPAN UNDER ATTACK
# --------------------------------------------------------------------------
def test_c1_arms_never_exceed_max_span_under_any_attack():
    corpus, _ = _corpus()
    for a in TH.battery():
        c = a.transform(corpus)
        for i in (1, 2):
            run = _run(c, i)
            assert INV.s5_max_span(run, True).holds, f"{a.attack_id}/arm{i}"


def test_timestamp_shift_cannot_break_max_span():
    corpus, _ = _corpus()
    for days in (-3650, -60, 60, 3650):
        c = TH.shift_timestamps(days)(corpus)
        assert INV.s5_max_span(_run(c, 1), True).holds, days


def test_s5_detects_an_over_long_incident():
    v = INV.s5_max_span(
        {"incidents": [{"member_event_ids": ["a", "b"]}],
         "inputs": type("I", (), {"ts": {"a": T0, "b": T0 + timedelta(days=400)}})()},
        arm_uses_c1=True)
    assert v.holds is False


def test_current_arm_is_not_held_to_c1():
    v = INV.s5_max_span(
        {"incidents": [{"member_event_ids": ["a", "b"]}],
         "inputs": type("I", (), {"ts": {"a": T0, "b": T0 + timedelta(days=400)}})()},
        arm_uses_c1=False)
    assert v.holds is True


# --------------------------------------------------------------------------
# H. S6/S7/S8 — EVENT INTEGRITY
# --------------------------------------------------------------------------
def test_assembly_never_invents_events_under_attack():
    corpus, _ = _corpus()
    for a in TH.battery():
        c = a.transform(corpus)
        assert INV.s6_no_event_creation(c, _run(c)).holds, a.attack_id


def test_s6_detects_an_invented_event():
    corpus, _ = _corpus()
    v = INV.s6_no_event_creation(
        corpus, {"incidents": [{"member_event_ids": ["__GHOST__"]}]})
    assert v.holds is False


def test_dropped_events_are_always_attributable_to_min_events():
    corpus, _ = _corpus()
    for a in TH.battery():
        c = a.transform(corpus)
        v = INV.s7_no_silent_deletion(c, _run(c))
        assert v.holds, f"{a.attack_id}: {v.detail}"


def test_assembly_does_not_mutate_inputs_under_attack():
    corpus, _ = _corpus()
    for a in TH.battery():
        c = a.transform(corpus)
        before = H.build_inputs(c).fingerprint()
        _run(c)
        after = H.build_inputs(c).fingerprint()
        assert INV.s8_no_mutation(before, after).holds, a.attack_id


def test_s8_detects_mutation():
    assert INV.s8_no_mutation({"a": 1}, {"a": 2}).holds is False


# --------------------------------------------------------------------------
# I. S10 — DUPLICATION
# --------------------------------------------------------------------------
@pytest.mark.parametrize("n", [1, 5, 20])
def test_duplicates_create_no_unexplained_identities(n):
    corpus, _ = _corpus()
    base = _run(corpus)
    dup = _run(TH.duplicate_events(n)(corpus))
    assert INV.s10_duplicates_no_new_identity(base, dup).holds


def test_duplicates_preserve_campaign_recall():
    corpus, gt = _corpus()
    mal, co = set(gt.malicious_event_ids), dict(gt.campaign_of)
    base = MEAS.campaign(_run(corpus), co, mal)
    dup = MEAS.campaign(_run(TH.duplicate_events(10)(corpus)), co, mal)
    assert dup["campaign_recall"] >= base["campaign_recall"]


def test_replay_creates_no_unexplained_identities():
    corpus, _ = _corpus()
    base = _run(corpus)
    rep = _run(TH.replay(10.0)(corpus))
    assert INV.s10_duplicates_no_new_identity(base, rep).holds


def test_s10_detects_an_unexplained_identity():
    v = INV.s10_duplicates_no_new_identity(
        {"incidents": [{"member_event_ids": ["a"]}]},
        {"incidents": [{"member_event_ids": ["a", "MINTED"]}]})
    assert v.holds is False


# --------------------------------------------------------------------------
# J. MIN_EVENTS — the primary security boundary
# --------------------------------------------------------------------------
def _stranding_corpus(stage_size, n_stages, gap_days=45):
    from packages.research.corpus.provenance import (
        CorpusProvenance, LicenceStatus, Tier)
    from packages.research.corpus.validation import Corpus

    prov = CorpusProvenance("p", Tier.TIER_0_SYNTHETIC, "test",
                            LicenceStatus.OPEN, "constructed", T0)
    ev, mal = [], set()
    for s in range(n_stages):
        for k in range(stage_size):
            eid = f"X{s}_{k}"
            ev.append(IREvent.build(
                eid, T0 + timedelta(days=gap_days * s, minutes=k), "exfil",
                actor="alice",
                entities=(Entity("WS", EntityType.HOST, "t"),)))
            mal.add(eid)
    return Corpus("strand", tuple(ev), prov), mal


def test_single_event_stages_are_lost_under_every_arm():
    """The low-and-slow evasion: MIN_EVENTS strands isolated events."""
    corpus, mal = _stranding_corpus(1, 3)
    for i in range(3):
        run = _run(corpus, i)
        members = {e for inc in run["incidents"]
                   for e in inc["member_event_ids"]}
        assert not (mal & members), f"arm{i} unexpectedly retained events"


def test_paired_stages_survive_the_same_spacing():
    corpus, mal = _stranding_corpus(2, 3)
    for i in range(3):
        run = _run(corpus, i)
        members = {e for inc in run["incidents"]
                   for e in inc["member_event_ids"]}
        assert mal <= members, f"arm{i} lost paired-stage events"


def test_stranding_is_not_caused_by_c1():
    """A_current loses them too, so this predates the C1 candidate."""
    corpus, mal = _stranding_corpus(1, 3)
    run = _run(corpus, 0)
    assert not run["incidents"]


def test_stranding_loss_is_reported_not_silent():
    corpus, _mal = _stranding_corpus(1, 3)
    v = INV.s7_no_silent_deletion(corpus, _run(corpus, 1))
    assert v.holds
    assert v.evidence["n_dropped"] > 0


# --------------------------------------------------------------------------
# K. BRIDGES AND SPOOFING — attacker leverage
# --------------------------------------------------------------------------
def test_benign_bridge_is_reachable_by_an_attacker():
    corpus, gt = _corpus("S25_multi_campaign_shared_infra")
    co, mal = dict(gt.campaign_of), set(gt.malicious_event_ids)
    base = MEAS.campaign(_run(corpus, 0), co, mal)
    atk = MEAS.campaign(_run(TH.inject_bridge("SRV-DB", "x")(corpus), 0), co, mal)
    assert atk["mixed_incidents"] >= base["mixed_incidents"]


def test_single_actor_spoof_defeats_actor_separation():
    corpus, gt = _corpus("S25_multi_campaign_shared_infra")
    co, mal = dict(gt.campaign_of), set(gt.malicious_event_ids)
    clean = MEAS.campaign(_run(corpus, 2), co, mal)
    spoof = MEAS.campaign(_run(TH.spoof_actor("mallory")(corpus), 2), co, mal)
    assert clean["mixed_incidents"] == 0
    assert spoof["mixed_incidents"] > clean["mixed_incidents"]


def test_actor_fragmentation_destroys_evidence_under_arm_c_only():
    corpus, gt = _corpus("S25_multi_campaign_shared_infra")
    co, mal = dict(gt.campaign_of), set(gt.malicious_event_ids)
    frag = TH.split_actors_per_event()(corpus)
    c = MEAS.campaign(_run(frag, 2), co, mal)
    a = MEAS.campaign(_run(frag, 0), co, mal)
    assert c["campaign_recall"] < a["campaign_recall"]


def test_entity_spoofing_can_force_a_merge():
    corpus, gt = _corpus("S25_multi_campaign_shared_infra")
    co, mal = dict(gt.campaign_of), set(gt.malicious_event_ids)
    clean = MEAS.campaign(_run(corpus, 2), co, mal)
    spoof = MEAS.campaign(_run(TH.spoof_entity(
        EntityType.IP, "203.0.113.250")(corpus), 2), co, mal)
    assert spoof["mixed_incidents"] >= clean["mixed_incidents"]


def test_scatter_attack_destroys_evidence_under_every_arm():
    corpus, gt = _corpus("S25_multi_campaign_shared_infra")
    co, mal = dict(gt.campaign_of), set(gt.malicious_event_ids)
    scattered = TH.scatter_beyond_window(45.0)(corpus)
    for i in range(3):
        assert MEAS.campaign(_run(scattered, i), co, mal)["campaign_recall"] == 0.0


# --------------------------------------------------------------------------
# L. S9 — PROVENANCE AND AUDITABILITY
# --------------------------------------------------------------------------
def test_every_incident_is_traceable():
    corpus, _ = _corpus()
    for i in range(3):
        run = _run(corpus, i)
        man = PROV.incident_manifest(corpus, run, H.ARMS[i], "rev123")
        assert PROV.traceability(man, corpus)["fully_traceable"]
        assert INV.s9_provenance(run, man).holds


def test_manifest_records_policy_and_revision():
    corpus, _ = _corpus()
    man = PROV.incident_manifest(corpus, _run(corpus), H.ARMS[2], "revABC")
    for inc in man["incidents"]:
        assert inc["assembly_policy"]["arm"] == "C_c1_actor_infra"
        assert inc["code_revision"] == "revABC"
        assert inc["source_entities"] and inc["source_events"]


def test_merge_audit_explains_accepted_and_refused_merges():
    corpus, _ = _corpus()
    audit = PROV.merge_audit(_run(corpus), H.ARMS[2])
    assert audit["n_accepted"] + audit["n_refused"] > 0
    for row in audit["accepted"] + audit["refused"]:
        assert row["operation"] and row["decision"] and row["relationship"]
    assert "no ML explanation" in audit["explanation_kind"]


def test_refused_merges_carry_a_reason():
    corpus, _ = _corpus()
    audit = PROV.merge_audit(_run(corpus), H.ARMS[2])
    for row in audit["refused"]:
        assert row.get("reason"), row


def test_s9_detects_a_provenance_gap():
    corpus, _ = _corpus()
    run = _run(corpus)
    man = PROV.incident_manifest(corpus, run, H.ARMS[2], "rev")
    for m in man["incidents"]:
        m["source_events"] = []
    assert INV.s9_provenance(run, man).holds is False


def test_actor_state_recorded_per_incident():
    corpus, _ = _corpus()
    man = PROV.incident_manifest(corpus, _run(corpus), H.ARMS[2], "rev")
    for inc in man["incidents"]:
        assert inc["actor_state"] in ("KNOWN", "CONFLICTING", "MISSING_OR_UNKNOWN")


# --------------------------------------------------------------------------
# M. S11 — RESOURCES
# --------------------------------------------------------------------------
def test_resource_measurement_records_runtime_and_edges():
    from packages.research.corpus.provenance import (
        CorpusProvenance, LicenceStatus, Tier)

    prov = CorpusProvenance("l", Tier.TIER_0_SYNTHETIC, "t", LicenceStatus.OPEN,
                            "c", T0)
    s = RES.measure(RES.synthetic_load(200, 10, 24.0, prov), H.ARMS[1])
    assert s["completed"] and s["runtime_s"] >= 0 and s["edges"] >= 0
    assert INV.s11_resource_measurable([s]).holds


def test_density_increases_edge_count():
    """Fewer entities means denser pairing — the adversary's lever."""
    from packages.research.corpus.provenance import (
        CorpusProvenance, LicenceStatus, Tier)

    prov = CorpusProvenance("l", Tier.TIER_0_SYNTHETIC, "t", LicenceStatus.OPEN,
                            "c", T0)
    sparse = RES.measure(RES.synthetic_load(300, 30, 24.0, prov), H.ARMS[1])
    dense = RES.measure(RES.synthetic_load(300, 3, 24.0, prov), H.ARMS[1])
    assert dense["edges"] > sparse["edges"] * 3


def test_growth_analysis_needs_two_samples():
    assert RES.growth_analysis([{"completed": True, "events": 10, "edges": 5}])[
        "exponent"] is None


def test_unavailable_sizes_are_recorded_not_extrapolated():
    m = RES.tested_maximum([{"events": 100, "completed": True, "edges": 1},
                            {"events": 10 ** 6, "completed": False}])
    assert 10 ** 6 in m["sizes_unavailable"]
    assert "no production scalability is claimed" in m["statement"]


def test_s11_fails_when_nothing_measured():
    assert INV.s11_resource_measurable([]).holds is False


# --------------------------------------------------------------------------
# N. S12 — THE ACTOR LIMITATION MUST STAY DOCUMENTED
# --------------------------------------------------------------------------
def test_actor_limitation_is_still_documented():
    docs = [_ROOT / "docs" / "security" / "THREAT_MODEL.md",
            _ROOT / "docs" / "research" / "PHASE14_INDEPENDENT_INCIDENT_VALIDATION.md"]
    assert INV.s12_actor_limitation_explicit(docs).holds


def test_s12_fails_when_documentation_is_missing():
    assert INV.s12_actor_limitation_explicit(["/nope.md"]).holds is False


# --------------------------------------------------------------------------
# O. MUTATION TESTING — the invariants must notice corruption
# --------------------------------------------------------------------------
def test_mutation_battery_misses_nothing():
    corpus, _ = _corpus()
    rows = MUT.mutation_battery(corpus, _run(corpus), H.ARMS[2])
    missed = [r for r in rows
              if not r["detected"] and "control" not in r["mutation"]]
    assert not missed, missed


def test_mutation_battery_includes_a_passing_control():
    corpus, _ = _corpus()
    rows = MUT.mutation_battery(corpus, _run(corpus), H.ARMS[2])
    controls = [r for r in rows if "control" in r["mutation"]]
    assert controls and all(not c["detected"] for c in controls), \
        "a control must NOT be flagged, or the harness flags everything"


# --------------------------------------------------------------------------
# P. ARTIFACT GATES
# --------------------------------------------------------------------------
def test_manifest_freezes_every_threshold():
    m = _artifact("phase15_selection_manifest.json")
    c = m["frozen_config"]
    assert c["MAX_SPAN_days"] == 30 and c["MIN_EVENTS"] == 2
    assert c["OP1_WINDOW_hours"] == 48.0 and c["MAX_ENTITY_EVENTS"] == 1500
    assert "tuning against a test case" in m["no_tuning"]


def test_attack_artifact_records_no_invariant_failures():
    a = _artifact("attacks.json")
    assert a["invariant_summary"]["failed"] == []
    assert a["invariant_summary"]["n_checked"] > 500


def test_attack_artifact_is_tier_zero():
    assert _artifact("attacks.json")["claim_level"] == "TIER_0_CONTROLLED"


def test_order_invariance_recorded_for_every_target_and_arm():
    a = _artifact("attacks.json")
    assert len(a["order_invariance"]) >= 15
    for k, v in a["order_invariance"].items():
        assert v["holds"] is True, k


def test_minevents_artifact_records_the_loss():
    m = _artifact("minevents.json")
    assert m["min_events"] == 2
    lossy = [r for r in m["rows"] if r["malicious_lost"]]
    assert lossy, "the stranding attack must be recorded"
    assert all(r["stage_size"] < 2 for r in lossy), \
        "only sub-MIN_EVENTS stages should strand"


def test_minevents_loss_affects_all_arms_equally():
    m = _artifact("minevents.json")
    lossy_arms = {r["arm"] for r in m["rows"] if r["malicious_lost"]}
    assert lossy_arms == {"A_current", "B_c1", "C_c1_actor_infra"}


def test_malformed_artifact_has_no_unsafe_actor_or_id_case():
    m = _artifact("malformed.json")
    for case in ("whitespace_event_id", "actor_is_infinity", "actor_is_nan",
                 "actor_placeholder"):
        row = next(r for r in m["cases"] if r["case"] == case)
        assert row["safe"], case


def test_resource_artifact_records_growth_and_tested_maximum():
    r = _artifact("resources.json")
    assert r["growth"]["exponent"] is not None
    assert r["tested_maximum"]["max_events_completed"] > 0
    assert 1000000 in r["tested_maximum"]["sizes_unavailable"]


def test_provenance_artifact_is_fully_traceable():
    p = _artifact("provenance.json")
    for k, v in p.items():
        assert v["traceability"]["fully_traceable"], k


# --------------------------------------------------------------------------
# Q. REGRESSION AND BASELINE PROTECTION
# --------------------------------------------------------------------------
def test_phase14_populations_still_reproduce():
    from packages.research.external_incident import populations as P

    for pop in P.family_b():
        corpus, _ = P.build(pop)
        run = H.run_arm(corpus, H.ARMS[2])
        assert len(run["incidents"]) == pop.value


def test_phase13_scenarios_still_render_and_assemble():
    for sid in list(SYN.SCENARIOS)[:10]:
        corpus, _ = SYN.render(SYN.SCENARIOS[sid])
        for i in range(3):
            H.run_arm(corpus, i and H.ARMS[i] or H.ARMS[0])


def test_schema_fixes_did_not_break_the_synthetic_corpus():
    from packages.research.corpus.validation import validate_events

    for sid, spec in SYN.SCENARIOS.items():
        corpus, _ = SYN.render(spec)
        validate_events(corpus.events)


def test_baseline_v1_untouched():
    # Scoped to this phase's OWN diff (base -> this phase's branch tip), not to
    # HEAD. Diffing HEAD made the guard blame this phase for a protected-file
    # change made by a LATER phase — Phase 18 deliberately changed
    # services/graph/incidents.py to resolve REL-01, and tripped seven of these
    # at once. Both endpoints are now fixed commits, so this asserts the
    # historical fact it always meant and stays true regardless of what follows.
    r = subprocess.run(["git", "diff", "--exit-code",
                        "sentinel-phase14-independent-incident-validation",
                        "sentinel-phase15-security-validation",
                        "--", "experiments/baseline_v1.yaml"],
                       cwd=_ROOT, capture_output=True, text=True)
    if "unknown revision" in r.stderr:
        pytest.skip("phase 14 branch unavailable")
    assert r.returncode == 0, r.stdout


def test_services_and_datasets_untouched():
    # Scoped to this phase's OWN diff (base -> this phase's branch tip), not to
    # HEAD. Diffing HEAD made the guard blame this phase for a protected-file
    # change made by a LATER phase — Phase 18 deliberately changed
    # services/graph/incidents.py to resolve REL-01, and tripped seven of these
    # at once. Both endpoints are now fixed commits, so this asserts the
    # historical fact it always meant and stays true regardless of what follows.
    r = subprocess.run(["git", "diff", "--name-only",
                        "sentinel-phase14-independent-incident-validation",
                        "sentinel-phase15-security-validation",
                        "--", "services/", "packages/datasets/"],
                       cwd=_ROOT, capture_output=True, text=True)
    if "unknown revision" in r.stderr:
        pytest.skip("phase 14 branch unavailable")
    assert r.stdout.strip() == "", f"modified: {r.stdout}"


def test_no_threshold_was_changed_by_this_phase():
    from services.graph import fuse as F
    from services.graph import incidents as INC

    assert INC.CAMPAIGN_WINDOW == timedelta(days=30)
    assert INC.MIN_EVENTS == 2
    assert INC.TAU == 0.90
    assert F.WINDOW == timedelta(hours=48)
    assert F.MAX_ENTITY_EVENTS == 1500
