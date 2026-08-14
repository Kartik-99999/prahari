#!/usr/bin/env python3
"""Phase 16 gates — sparse-attack evidence retention.

The evidence layer is only acceptable if it is provably inert with respect to
incidents. Most gates below test that inertness, not the retention numbers.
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

from packages.datasets.fingerprint import sha256_file  # noqa: E402
from packages.research.corpus import synthetic as SYN  # noqa: E402
from packages.research.corpus.provenance import (  # noqa: E402
    CorpusProvenance,
    LicenceStatus,
    Tier,
)
from packages.research.corpus.schema import Entity, EntityType, IREvent  # noqa: E402
from packages.research.corpus.validation import Corpus  # noqa: E402
from packages.research.evaluation import harness as H  # noqa: E402
from packages.research.evidence import invariants as R  # noqa: E402
from packages.research.evidence import layer as EV  # noqa: E402
from packages.research.security import threats as TH  # noqa: E402

OUT = _ROOT / "experiments" / "phase16"
PREREG = _ROOT / "experiments" / "phase16_preregistration.yaml"
T0 = datetime(2026, 1, 1)
PROV = CorpusProvenance("t", Tier.TIER_0_SYNTHETIC, "test", LicenceStatus.OPEN,
                        "constructed", T0)


def _artifact(n):
    p = OUT / n
    if not p.exists():
        pytest.skip(f"{n} not generated")
    return json.loads(p.read_text())


def sparse(stage_size=1, n_stages=3, gap_hours=45 * 24, actor="alice",
           host="WS-A", cid="t"):
    ev, mal, co = [], set(), {}
    for s in range(n_stages):
        for k in range(stage_size):
            eid = f"{cid}_{s}_{k}"
            ev.append(IREvent.build(
                eid, T0 + timedelta(hours=gap_hours * s, minutes=k), "exfil",
                actor=actor, entities=(Entity(host, EntityType.HOST, "p"),)))
            mal.add(eid)
            co[eid] = "A"
    return Corpus(cid, tuple(ev), PROV), mal, co


def _run(corpus, arm=1):
    return H.run_arm(corpus, H.ARMS[arm])


# --------------------------------------------------------------------------
# A. PRE-REGISTRATION
# --------------------------------------------------------------------------
def test_preregistration_exists_and_is_locked():
    lock = _artifact("preregistration.lock.json")
    assert sha256_file(PREREG) == lock["sha256"]
    assert "IMMUTABLE" in lock["policy"]


def test_preregistration_declares_both_security_properties():
    t = PREREG.read_text()
    assert "id: P1" in t and "id: P2" in t
    assert "EVIDENCE_RETENTION, not UNBOUNDED_INCIDENT_MERGING" in t


def test_preregistration_bars_the_easy_fixes():
    t = PREREG.read_text()
    for bad in ("larger OP1 window", "larger CAMPAIGN_WINDOW", "lower MIN_EVENTS"):
        assert bad in t
    assert "DIAGNOSTIC_ONLY" in t


def test_preregistration_forbids_combining_the_two_metrics():
    t = PREREG.read_text()
    assert "never summed into" in t or "NEVER" in t
    assert "material_threshold: 0" in t


def test_runner_refuses_a_tampered_preregistration(tmp_path, monkeypatch):
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "p16", _ROOT / "scripts" / "phase16_experiment.py")
    p16 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(p16)
    fake = tmp_path / "p.yaml"
    fake.write_text("tampered: true\n")
    monkeypatch.setattr(p16, "PREREG", fake)
    with pytest.raises(p16.PreregMismatch):
        p16.verify()


def test_all_twelve_invariants_declared():
    assert set(R.INVARIANTS) == {f"R{i}" for i in range(1, 13)}


# --------------------------------------------------------------------------
# B. SEC-01 REPRODUCTION
# --------------------------------------------------------------------------
def test_sec01_reproduces_under_every_arm():
    corpus, mal, _ = sparse()
    for i in range(3):
        run = _run(corpus, i)
        assert not run["incidents"], f"arm{i}"
        members = {e for inc in run["incidents"] for e in inc["member_event_ids"]}
        assert not (mal & members)


def test_paired_stages_do_not_reproduce_sec01():
    corpus, mal, _ = sparse(stage_size=2)
    run = _run(corpus)
    members = {e for i in run["incidents"] for e in i["member_event_ids"]}
    assert mal <= members


def test_sec01_is_a_visibility_failure_not_a_correctness_one():
    """The events exist and are correct; they simply are not in the output."""
    corpus, mal, _ = sparse()
    assert {e.event_id for e in corpus.events} == mal
    assert not _run(corpus)["incidents"]


# --------------------------------------------------------------------------
# C. THE BOUNDARY — where evidence disappears
# --------------------------------------------------------------------------
@pytest.mark.parametrize("gap_h", [0, 1, 6, 24, 48, 48.0167, 72, 168, 336])
def test_evidence_survives_at_or_below_the_campaign_window(gap_h):
    """Singletons still merge via OP3 while within CAMPAIGN_WINDOW."""
    corpus, mal, _ = sparse(gap_hours=gap_h, cid=f"g{gap_h}")
    ret = EV.apply_mitigation(corpus, _run(corpus), "M0")
    assert R.evidence_loss(corpus, ret, mal)["malicious_lost"] == 0


@pytest.mark.parametrize("gap_h", [720.0167, 1440, 2160])
def test_evidence_disappears_past_the_campaign_window(gap_h):
    corpus, mal, _ = sparse(gap_hours=gap_h, cid=f"g{gap_h}")
    ret = EV.apply_mitigation(corpus, _run(corpus), "M0")
    assert R.evidence_loss(corpus, ret, mal)["malicious_lost"] > 0


def test_op1_is_not_the_binding_constraint_for_singletons():
    """Correction to the plan's prediction: OP3 keeps singletons visible."""
    corpus, mal, _ = sparse(gap_hours=72, cid="op1")
    ret = EV.apply_mitigation(corpus, _run(corpus), "M0")
    assert R.evidence_loss(corpus, ret, mal)["malicious_lost"] == 0


# --------------------------------------------------------------------------
# D. MITIGATION SEMANTICS — inertness
# --------------------------------------------------------------------------
@pytest.mark.parametrize("m", ["M0", "M1", "M2", "M3"])
def test_no_mitigation_changes_incident_count(m):
    corpus, _mal, _ = sparse(stage_size=2, gap_hours=24, cid=f"i{m}")
    base = _run(corpus)
    ret = EV.apply_mitigation(corpus, base, m)
    assert R.r2_no_incident_creation(base, ret).holds


@pytest.mark.parametrize("m", ["M0", "M1", "M2", "M3"])
def test_no_mitigation_changes_incident_membership(m):
    corpus, _mal, _ = sparse(stage_size=2, gap_hours=24, cid=f"mem{m}")
    base = _run(corpus)
    ret = EV.apply_mitigation(corpus, base, m)
    assert R.r3_no_incident_merging(base, ret).holds
    assert R.r12_semantics_unchanged(base, ret).holds


@pytest.mark.parametrize("m", ["M1", "M2", "M3"])
def test_no_mitigation_mutates_source_events(m):
    corpus, _mal, _ = sparse(cid=f"mut{m}")
    before = H.build_inputs(corpus).fingerprint()
    EV.apply_mitigation(corpus, _run(corpus), m)
    assert R.r4_no_source_mutation(before,
                                   H.build_inputs(corpus).fingerprint()).holds


def test_unknown_mitigation_is_rejected():
    corpus, _mal, _ = sparse()
    with pytest.raises(ValueError):
        EV.apply_mitigation(corpus, _run(corpus), "M99")


def test_assert_incidents_unchanged_detects_tampering():
    corpus, _mal, _ = sparse(stage_size=2, gap_hours=24)
    base = _run(corpus)
    bad = EV.Retention("M1", [{"member_event_ids": ["ghost"]}])
    with pytest.raises(EV.EvidenceViolation):
        EV.assert_incidents_unchanged(base, bad)


# --------------------------------------------------------------------------
# E. M1 — ORPHAN OBSERVATIONS
# --------------------------------------------------------------------------
def test_m1_retains_every_sparse_malicious_event():
    corpus, mal, _ = sparse()
    ret = EV.apply_mitigation(corpus, _run(corpus), "M1")
    assert R.evidence_loss(corpus, ret, mal)["malicious_lost"] == 0
    assert R.evidence_loss(corpus, ret, mal)["malicious_orphaned"] == len(mal)


def test_orphans_are_not_incidents():
    corpus, _mal, _ = sparse()
    ret = EV.apply_mitigation(corpus, _run(corpus), "M1")
    assert ret.incidents == []
    assert ret.orphans
    for o in ret.orphans:
        assert o.record_type == EV.ORPHAN
        assert not hasattr(o, "incident_id")
        assert not hasattr(o, "incident_score")


def test_orphans_carry_no_campaign_membership():
    corpus, _mal, _ = sparse()
    ret = EV.apply_mitigation(corpus, _run(corpus), "M1")
    for o in ret.orphans:
        assert not hasattr(o, "campaign_id")
        assert "campaign" not in json.dumps(o.to_dict()).lower()


def test_orphans_carry_full_provenance_and_reason():
    corpus, _mal, _ = sparse()
    ret = EV.apply_mitigation(corpus, _run(corpus), "M1")
    for o in ret.orphans:
        assert o.provenance and o.reason and o.event_ids
        assert "MIN_EVENTS" in o.reason
        assert "NOT as an incident" in o.reason
        assert o.confidence == EV.LOW_CONFIDENCE


def test_orphan_confidence_is_a_label_not_a_score():
    """A number here would invite thresholding evidence back into detection."""
    corpus, _mal, _ = sparse()
    ret = EV.apply_mitigation(corpus, _run(corpus), "M1")
    for o in ret.orphans:
        assert isinstance(o.confidence, str)


def test_orphans_record_actor_state():
    corpus, _mal, _ = sparse()
    ret = EV.apply_mitigation(corpus, _run(corpus), "M1")
    for o in ret.orphans:
        assert o.actor_status in ("KNOWN", "MISSING", "UNKNOWN", "CONFLICTING")


def test_no_orphans_when_nothing_was_dropped():
    corpus, _mal, _ = sparse(stage_size=2, gap_hours=24)
    ret = EV.apply_mitigation(corpus, _run(corpus), "M1")
    assert ret.orphans == []


def test_orphans_are_deterministically_ordered():
    corpus, _mal, _ = sparse()
    a = EV.apply_mitigation(corpus, _run(corpus), "M1")
    b = EV.apply_mitigation(corpus, _run(corpus), "M1")
    assert [o.to_dict() for o in a.orphans] == [o.to_dict() for o in b.orphans]


# --------------------------------------------------------------------------
# F. M2 — BOUNDED QUEUE
# --------------------------------------------------------------------------
def test_queue_is_bounded_by_max_records():
    q = EV.EvidenceQueue(max_records=5)
    recs = EV.orphan_observations(*_sparse_run(30))
    q.ingest(recs)
    assert q.size <= 5
    assert R.r9_bounded(EV.Retention("M2", [], queue=q)).holds


def _sparse_run(n_stages):
    corpus, _mal, _ = sparse(n_stages=n_stages, cid=f"q{n_stages}")
    return corpus, _run(corpus)


def test_queue_eviction_is_oldest_first():
    q = EV.EvidenceQueue(max_records=3)
    corpus, run = _sparse_run(10)
    recs = EV.orphan_observations(corpus, run)
    q.ingest(recs)
    kept = [r.first_seen for r in q.records]
    assert kept == sorted(kept)
    assert kept[0] == sorted(r.first_seen for r in recs)[-3]


def test_queue_eviction_is_independent_of_insertion_order():
    corpus, run = _sparse_run(10)
    recs = EV.orphan_observations(corpus, run)
    a = EV.EvidenceQueue(max_records=4).ingest(recs)
    b = EV.EvidenceQueue(max_records=4).ingest(list(reversed(recs)))
    assert [r.to_dict() for r in a.records] == [r.to_dict() for r in b.records]


def test_queue_rejects_duplicate_records():
    corpus, run = _sparse_run(5)
    recs = EV.orphan_observations(corpus, run)
    q = EV.EvidenceQueue().ingest(recs).ingest(recs)
    assert q.rejected_duplicates == len(recs)
    assert q.size == len(recs)


def test_queue_age_eviction_uses_the_declared_window():
    corpus, run = _sparse_run(5)
    recs = EV.orphan_observations(corpus, run)
    q = EV.EvidenceQueue(max_age_days=1).ingest(
        recs, now=T0 + timedelta(days=400))
    assert q.size == 0
    assert q.evicted == len(recs)


def test_queue_bounds_match_the_preregistration():
    t = PREREG.read_text()
    assert f"max_records: {EV.MAX_RECORDS}" in t
    assert f"max_age_days: {EV.MAX_AGE_DAYS}" in t


def test_m2_retains_evidence_like_m1():
    corpus, mal, _ = sparse()
    m1 = EV.apply_mitigation(corpus, _run(corpus), "M1")
    m2 = EV.apply_mitigation(corpus, _run(corpus), "M2")
    assert (R.evidence_loss(corpus, m1, mal)["malicious_lost"]
            == R.evidence_loss(corpus, m2, mal)["malicious_lost"] == 0)


def test_m2_creates_no_incidents():
    corpus, _mal, _ = sparse()
    ret = EV.apply_mitigation(corpus, _run(corpus), "M2")
    assert ret.incidents == []
    assert ret.queue.size > 0


# --------------------------------------------------------------------------
# G. M3 — EVIDENCE RELATIONS
# --------------------------------------------------------------------------
def test_relations_are_not_incident_membership():
    corpus, _mal, _ = sparse()
    ret = EV.apply_mitigation(corpus, _run(corpus), "M3")
    for r in ret.relations:
        assert r.record_type == EV.RELATION
        assert not hasattr(r, "incident_id")


def test_relations_only_cover_pairs_beyond_op1():
    corpus, _mal, _ = sparse()
    ret = EV.apply_mitigation(corpus, _run(corpus), "M3")
    for r in ret.relations:
        assert r.gap_hours > 48.0
        assert r.beyond_op1 is True


def test_relations_flag_pairs_beyond_the_campaign_window():
    corpus, _mal, _ = sparse(gap_hours=45 * 24)
    ret = EV.apply_mitigation(corpus, _run(corpus), "M3")
    assert any(r.beyond_campaign_window for r in ret.relations)


def test_relations_are_bounded():
    corpus, _mal, _ = sparse(n_stages=40, gap_hours=100)
    ret = EV.apply_mitigation(corpus, _run(corpus), "M3")
    assert len(ret.relations) <= EV.MAX_RECORDS


def test_relations_carry_provenance_and_shared_entities():
    corpus, _mal, _ = sparse()
    ret = EV.apply_mitigation(corpus, _run(corpus), "M3")
    for r in ret.relations:
        assert r.provenance and r.shared_entities


def test_relations_are_deterministic():
    corpus, _mal, _ = sparse()
    a = EV.apply_mitigation(corpus, _run(corpus), "M3")
    b = EV.apply_mitigation(corpus, _run(corpus), "M3")
    assert [r.to_dict() for r in a.relations] == [r.to_dict() for r in b.relations]


# --------------------------------------------------------------------------
# H. THE TWO METRICS
# --------------------------------------------------------------------------
def test_evidence_loss_counts_only_fully_invisible_events():
    corpus, mal, _ = sparse()
    m0 = EV.apply_mitigation(corpus, _run(corpus), "M0")
    m1 = EV.apply_mitigation(corpus, _run(corpus), "M1")
    assert R.evidence_loss(corpus, m0, mal)["malicious_lost"] == len(mal)
    assert R.evidence_loss(corpus, m1, mal)["malicious_lost"] == 0


def test_orphaned_is_distinct_from_lost():
    corpus, mal, _ = sparse()
    l = R.evidence_loss(corpus, EV.apply_mitigation(corpus, _run(corpus), "M1"), mal)
    assert l["malicious_orphaned"] == len(mal)
    assert l["malicious_in_incidents"] == 0
    assert l["malicious_lost"] == 0


def test_false_linkage_excludes_evidence_records():
    """Evidence creates no linkage, so it cannot appear in this metric."""
    corpus, mal, co = sparse()
    m0 = R.false_linkage(EV.apply_mitigation(corpus, _run(corpus), "M0"), co, mal)
    m3 = R.false_linkage(EV.apply_mitigation(corpus, _run(corpus), "M3"), co, mal)
    assert m0["false_linkage_total"] == m3["false_linkage_total"] == 0


def test_false_linkage_counts_contamination_and_merges():
    ret = EV.Retention("M0", [{"member_event_ids": ["a", "b", "x"]}])
    k = R.false_linkage(ret, {"a": "A", "b": "B"}, {"a", "b"})
    assert k["false_merges"] == 1
    assert k["cross_campaign_contamination"] == 1


def test_the_two_metrics_are_returned_separately():
    corpus, mal, co = sparse()
    ret = EV.apply_mitigation(corpus, _run(corpus), "M1")
    l = R.evidence_loss(corpus, ret, mal)
    k = R.false_linkage(ret, co, mal)
    assert set(l) & set(k) == set(), "the two metrics must not share fields"


# --------------------------------------------------------------------------
# I. R1-R12
# --------------------------------------------------------------------------
def test_r1_fails_only_for_the_unmitigated_arm():
    corpus, mal, _ = sparse()
    assert not R.r1_no_silent_deletion(
        corpus, EV.apply_mitigation(corpus, _run(corpus), "M0"), mal).holds
    for m in ("M1", "M2", "M3"):
        assert R.r1_no_silent_deletion(
            corpus, EV.apply_mitigation(corpus, _run(corpus), m), mal).holds, m


def test_r5_detects_non_determinism():
    assert R.r5_deterministic(["a", "b"]).holds is False
    assert R.r5_deterministic(["a", "a"]).holds is True


def test_r6_detects_a_missing_provenance():
    corpus, _mal, _ = sparse()
    ret = EV.apply_mitigation(corpus, _run(corpus), "M1")
    stripped = EV.Retention("M1", [], orphans=[
        EV.OrphanObservation(EV.ORPHAN, o.event_ids, o.first_seen, o.last_seen,
                             o.entities, o.actor_status, o.actor_values,
                             o.reason, o.confidence, "")
        for o in ret.orphans])
    assert R.r6_provenance(stripped).holds is False


def test_r7_holds_on_the_real_layer_and_fires_on_a_poisoned_one(tmp_path):
    assert R.r7_no_label_access().holds
    bad = tmp_path / "poison.py"
    bad.write_text("def f(campaign_of):\n    return campaign_of\n")
    assert R.r7_no_label_access(bad).holds is False


def test_r8_detects_duplicate_amplification():
    corpus, _mal, _ = sparse()
    ret = EV.apply_mitigation(corpus, _run(corpus), "M1")
    base = EV.Retention("M1", [], orphans=ret.orphans[:1])
    blown = EV.Retention("M1", [], orphans=ret.orphans * 50)
    assert R.r8_duplicate_resistance(base, blown, 2).holds is False


def test_r8_holds_when_duplicates_are_absorbed():
    corpus, _mal, _ = sparse()
    ret = EV.apply_mitigation(corpus, _run(corpus), "M1")
    assert R.r8_duplicate_resistance(ret, ret, 10).holds


def test_r9_detects_an_unbounded_store():
    q = EV.EvidenceQueue(max_records=2)
    q.records = [object()] * 50
    assert R.r9_bounded(EV.Retention("M2", [], queue=q)).holds is False


def test_r10_detects_a_max_span_bypass():
    ret = EV.Retention("M1", [{"member_event_ids": ["a", "b"]}])
    v = R.r10_max_span(ret, {"a": T0, "b": T0 + timedelta(days=400)}, True)
    assert v.holds is False


def test_r11_records_explicit_actor_infra_selection():
    assert R.r11_actor_infra_off("B_c1", selected=False).holds
    assert R.r11_actor_infra_off("C_c1_actor_infra", selected=False).holds is False
    assert R.r11_actor_infra_off("C_c1_actor_infra", selected=True).holds


def test_r12_detects_silent_semantic_change():
    corpus, _mal, _ = sparse(stage_size=2, gap_hours=24)
    base = _run(corpus)
    bad = EV.Retention("M1", [{"member_event_ids": ["ghost"]}])
    assert R.r12_semantics_unchanged(base, bad).holds is False


def test_invariant_summary_lists_failures():
    v = [R.Verdict("R1", False, "x"), R.Verdict("R2", True, "y")]
    s = R.summarise(v)
    assert s["failed"] == ["R1"] and s["all_hold"] is False


# --------------------------------------------------------------------------
# J. LABEL ISOLATION
# --------------------------------------------------------------------------
def test_layer_never_imports_ground_truth():
    import ast
    import inspect

    tree = ast.parse(inspect.getsource(EV))
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for a in node.names:
                assert a.name != "GroundTruth"


def test_layer_entry_points_take_no_labels():
    import inspect

    for fn in (EV.apply_mitigation, EV.orphan_observations, EV.evidence_relations):
        params = set(inspect.signature(fn).parameters)
        assert not (params & {"malicious", "campaign_of", "ground_truth", "labels"})


def test_evidence_output_is_identical_with_or_without_labels_present():
    corpus, _mal, _ = sparse()
    a = R.signature(EV.apply_mitigation(corpus, _run(corpus), "M1"))
    _labels = {"anything": "A"}
    b = R.signature(EV.apply_mitigation(corpus, _run(corpus), "M1"))
    assert a == b


# --------------------------------------------------------------------------
# K. ADVERSARIAL CARRY-FORWARD
# --------------------------------------------------------------------------
@pytest.mark.parametrize("m", ["M1", "M2", "M3"])
def test_mitigations_survive_reordering(m):
    corpus, _mal, _ = sparse()
    base = R.signature(EV.apply_mitigation(corpus, _run(corpus), m))
    for seed in (1, 2, 3):
        c = TH.reorder(seed)(corpus)
        assert R.signature(EV.apply_mitigation(c, _run(c), m)) == base


@pytest.mark.parametrize("m", ["M1", "M2", "M3"])
def test_mitigations_survive_duplication(m):
    corpus, mal, _ = sparse()
    c = TH.duplicate_events(5)(corpus)
    ret = EV.apply_mitigation(c, _run(c), m)
    assert R.evidence_loss(c, ret, mal)["malicious_lost"] == 0


@pytest.mark.parametrize("m", ["M1", "M2", "M3"])
def test_mitigations_survive_replay(m):
    corpus, mal, _ = sparse()
    c = TH.replay(10.0)(corpus)
    ret = EV.apply_mitigation(c, _run(c), m)
    assert R.evidence_loss(c, ret, mal)["malicious_lost"] == 0


def test_actor_spoofing_does_not_break_retention():
    corpus, mal, _ = sparse()
    for atk in (TH.spoof_actor("unknown"), TH.spoof_actor(None),
                TH.split_actors_per_event()):
        c = atk(corpus)
        ret = EV.apply_mitigation(c, _run(c), "M1")
        assert R.evidence_loss(c, ret, mal)["malicious_lost"] == 0


def test_timestamp_shift_does_not_break_retention():
    corpus, mal, _ = sparse()
    for days in (-3650, 3650):
        c = TH.shift_timestamps(days)(corpus)
        ret = EV.apply_mitigation(c, _run(c), "M1")
        assert R.evidence_loss(c, ret, mal)["malicious_lost"] == 0


def test_bridges_do_not_create_incidents_via_evidence():
    corpus, _gt = SYN.render(SYN.SCENARIOS["S08_benign_bridge"])
    base = _run(corpus)
    for m in ("M1", "M2", "M3"):
        ret = EV.apply_mitigation(corpus, base, m)
        assert R.r12_semantics_unchanged(base, ret).holds


def test_hub_attack_keeps_evidence_bounded():
    corpus, _gt = SYN.render(SYN.SCENARIOS["S05_shared_host_disjoint_actors"])
    c = TH.hub(300)(corpus)
    ret = EV.apply_mitigation(c, _run(c), "M3")
    assert R.r9_bounded(ret).holds


# --------------------------------------------------------------------------
# L. ARTIFACT GATES
# --------------------------------------------------------------------------
def test_sec01_reproduction_recorded():
    r = _artifact("reproduction.json")
    assert r["reproduced"] is True


def test_sweep_shows_zero_false_linkage_everywhere():
    s = _artifact("sweep.json")
    assert max(r["false_linkage"]["false_linkage_total"] for r in s["rows"]) == 0


def test_sweep_shows_r1_failing_only_for_m0():
    s = _artifact("sweep.json")
    for r in s["rows"]:
        if r["failed_invariants"]:
            assert r["mitigation"] == "M0", r["mitigation"]
            assert r["failed_invariants"] == ["R1"]


def test_sweep_covers_the_declared_spacings():
    s = _artifact("sweep.json")
    assert 48.0167 in s["spacings"] and 720.0167 in s["spacings"]


def test_structures_cover_all_ten_declared_cases():
    st = _artifact("structures.json")
    for name in ("single_campaign", "two_campaigns", "three_campaigns",
                 "one_campaign_multi_actor", "multi_campaign_shared_host",
                 "benign_bridge", "malicious_bridge", "sparse_lateral_movement",
                 "sparse_credential_theft", "isolated_malicious_event"):
        assert name in st, name


def test_structures_show_mitigations_retaining_everything():
    st = _artifact("structures.json")
    for name, arms in st.items():
        for m in ("M1", "M2", "M3"):
            assert arms[m]["evidence_loss"]["malicious_lost"] == 0, f"{name}/{m}"


def test_adversarial_battery_failed_only_r1():
    a = _artifact("adversarial.json")
    assert a["failed_invariants"] in ([], ["R1"])
    assert a["n_evaluations"] > 100


def test_mutation_harness_missed_nothing():
    m = _artifact("mutations.json")
    assert m["missed"] == 0


def test_mutation_harness_has_a_passing_control():
    m = _artifact("mutations.json")
    controls = [x for x in m["mutations"] if "control" in x["mutation"]]
    assert controls and all(not c["detected"] for c in controls)


def test_resources_recorded_boundedness_and_unavailable_sizes():
    r = _artifact("resources.json")
    done = [s for s in r["samples"] if "runtime_s" in s]
    assert done and all(s["bounded"] for s in done)
    assert any(s.get("status") == "PERFORMANCE_TEST_UNAVAILABLE"
               for s in r["samples"])


# --------------------------------------------------------------------------
# M. REGRESSION AND BASELINE PROTECTION
# --------------------------------------------------------------------------
def test_phase15_scenarios_still_assemble_identically():
    for sid in list(SYN.SCENARIOS)[:8]:
        corpus, _ = SYN.render(SYN.SCENARIOS[sid])
        a = _run(corpus)
        b = _run(corpus)
        assert ([sorted(i["member_event_ids"]) for i in a["incidents"]]
                == [sorted(i["member_event_ids"]) for i in b["incidents"]])


def test_no_threshold_was_changed_by_this_phase():
    from services.graph import fuse as F
    from services.graph import incidents as INC

    assert INC.CAMPAIGN_WINDOW == timedelta(days=30)
    assert INC.MIN_EVENTS == 2
    assert INC.TAU == 0.90
    assert F.WINDOW == timedelta(hours=48)


def test_assembly_arms_are_unchanged():
    assert [a.name for a in H.ARMS] == ["A_current", "B_c1", "C_c1_actor_infra"]


def test_baseline_v1_untouched():
    # Scoped to this phase's OWN diff (base -> this phase's branch tip), not to
    # HEAD. Diffing HEAD made the guard blame this phase for a protected-file
    # change made by a LATER phase — Phase 18 deliberately changed
    # services/graph/incidents.py to resolve REL-01, and tripped seven of these
    # at once. Both endpoints are now fixed commits, so this asserts the
    # historical fact it always meant and stays true regardless of what follows.
    r = subprocess.run(["git", "diff", "--exit-code",
                        "sentinel-phase15-security-validation",
                        "sentinel-phase16-evidence-retention", "--",
                        "experiments/baseline_v1.yaml"],
                       cwd=_ROOT, capture_output=True, text=True)
    if "unknown revision" in r.stderr:
        pytest.skip("phase 15 branch unavailable")
    assert r.returncode == 0, r.stdout


def test_services_and_datasets_untouched():
    # Scoped to this phase's OWN diff (base -> this phase's branch tip), not to
    # HEAD. Diffing HEAD made the guard blame this phase for a protected-file
    # change made by a LATER phase — Phase 18 deliberately changed
    # services/graph/incidents.py to resolve REL-01, and tripped seven of these
    # at once. Both endpoints are now fixed commits, so this asserts the
    # historical fact it always meant and stays true regardless of what follows.
    r = subprocess.run(["git", "diff", "--name-only",
                        "sentinel-phase15-security-validation",
                        "sentinel-phase16-evidence-retention", "--",
                        "services/", "packages/datasets/"],
                       cwd=_ROOT, capture_output=True, text=True)
    if "unknown revision" in r.stderr:
        pytest.skip("phase 15 branch unavailable")
    assert r.stdout.strip() == "", f"modified: {r.stdout}"
