#!/usr/bin/env python3
"""Phase 14 gates — independent incident-response validation.

The central risk in this phase is epistemic: letting a dataset that was never
acquired contribute evidence, or letting a TIER 0 sweep be read as external
validation. Most gates below defend those two boundaries.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from packages.datasets.fingerprint import sha256_json  # noqa: E402
from packages.research.corpus.provenance import Tier, assert_not_overclaimed  # noqa: E402
from packages.research.corpus.schema import ActorStatus, SchemaViolation  # noqa: E402
from packages.research.evaluation import harness as H  # noqa: E402
from packages.research.evaluation import measures as M  # noqa: E402
from packages.research.external_incident import gate as G  # noqa: E402
from packages.research.external_incident import populations as P  # noqa: E402

OUT = _ROOT / "experiments" / "phase14"
ARMS = ("A_current", "B_c1", "C_c1_actor_infra")
V = G.VerificationStatus


def _artifact(n):
    p = OUT / n
    if not p.exists():
        pytest.skip(f"{n} not generated")
    return json.loads(p.read_text())


def cand(**kw):
    d = dict(dataset_id="d", source="s", verification=V.ACQUIRED_AND_VERIFIED,
             generator="independent lab",
             capabilities={c: "AVAILABLE" for c in G.ALL_CAPABILITIES})
    d.update(kw)
    return G.Candidate(**d)


# --------------------------------------------------------------------------
# A. VERIFICATION STATUS — leads must never become evidence
# --------------------------------------------------------------------------
def test_documented_candidate_is_not_measured():
    c = cand(verification=V.DOCUMENTED_NOT_ACQUIRED)
    assert c.is_measured is False
    assert c.capability_status == "UNVERIFIED_CLAIM_FROM_DOCUMENTATION"


def test_acquired_candidate_is_measured():
    assert cand().is_measured is True
    assert cand().capability_status == "MEASURED"


def test_documented_candidate_is_blocked_even_with_perfect_capabilities():
    """The whole point: good documentation is not acquisition."""
    c = cand(verification=V.DOCUMENTED_NOT_ACQUIRED)
    for track in (1, 2):
        g = G.track_gate(c, track)
        assert g["status"] == G.GateStatus.BLOCKED.value
        assert "never acquired" in g["reason"]


def test_unreachable_candidate_is_blocked():
    c = cand(verification=V.UNREACHABLE)
    assert G.track_gate(c, 1)["status"] == G.GateStatus.BLOCKED.value


def test_documented_candidate_cannot_be_used_externally():
    a = G.assess(cand(verification=V.DOCUMENTED_NOT_ACQUIRED))
    assert a["usable_for_external_validation"] is False


# --------------------------------------------------------------------------
# B. INDEPENDENCE
# --------------------------------------------------------------------------
def test_own_generator_is_not_independent():
    i = G.independence(cand(generator="prahari phase12.synthetic generator"))
    assert i["independent"] is False
    assert "system under test" in i["reason"]


def test_undocumented_generator_is_not_assumed_independent():
    i = G.independence(cand(generator=""))
    assert i["independent"] is False
    assert "absence of evidence" in i["reason"]


def test_independent_generator_is_accepted_only_when_acquired():
    assert G.independence(cand())["independent"] is True
    i = G.independence(cand(verification=V.DOCUMENTED_NOT_ACQUIRED,
                            generator="somebody else"))
    assert i["independent"] is None
    assert "never acquired" in i["reason"]


def test_external_validation_requires_both_readiness_and_independence():
    a = G.assess(cand(generator="prahari phase12.synthetic generator"))
    assert a["track1_c1"]["status"] == G.GateStatus.READY.value
    assert a["usable_for_external_validation"] is False, \
        "ready but not independent must not count as external validation"


# --------------------------------------------------------------------------
# C. TWO-TRACK GATE
# --------------------------------------------------------------------------
def test_track1_needs_timestamps_entities_and_campaigns():
    for missing in ("timestamps", "entities", "campaign_labels"):
        caps = {c: "AVAILABLE" for c in G.ALL_CAPABILITIES}
        caps[missing] = "UNAVAILABLE"
        g = G.track_gate(cand(capabilities=caps), 1)
        assert g["status"] == G.GateStatus.BLOCKED.value
        assert missing in g["missing"]


def test_missing_actors_makes_track2_unavailable_not_failed():
    """§B — a capability that does not exist has not been tested."""
    caps = {c: "AVAILABLE" for c in G.ALL_CAPABILITIES}
    for k in ("actors", "multi_actor_campaigns", "shared_infrastructure"):
        caps[k] = "UNAVAILABLE"
    c = cand(capabilities=caps)
    assert G.track_gate(c, 1)["status"] == G.GateStatus.READY.value
    g2 = G.track_gate(c, 2)
    assert g2["status"] == G.GateStatus.UNAVAILABLE.value
    assert "not a failure" in g2["reason"]


def test_track1_can_pass_while_track2_is_unavailable():
    caps = {c: "AVAILABLE" for c in G.ALL_CAPABILITIES}
    caps["actors"] = "UNAVAILABLE"
    a = G.assess(cand(capabilities=caps))
    assert a["track1_c1"]["status"] == G.GateStatus.READY.value
    assert a["arm_C_status"] == G.GateStatus.UNAVAILABLE.value


def test_track2_blocked_for_a_non_actor_reason_is_not_unavailable():
    caps = {c: "AVAILABLE" for c in G.ALL_CAPABILITIES}
    caps["timestamps"] = "UNAVAILABLE"
    assert G.track_gate(cand(capabilities=caps), 2)["status"] == \
        G.GateStatus.BLOCKED.value


def test_gate_names_the_exact_missing_fields():
    caps = {c: "AVAILABLE" for c in G.ALL_CAPABILITIES}
    caps["campaign_labels"] = "UNAVAILABLE"
    caps["entities"] = "PARTIAL"
    g = G.track_gate(cand(capabilities=caps), 1)
    assert set(g["missing"]) == {"campaign_labels", "entities"}


def test_partial_capability_does_not_satisfy_a_requirement():
    caps = {c: "AVAILABLE" for c in G.ALL_CAPABILITIES}
    caps["timestamps"] = "PARTIAL"
    assert "timestamps" in G.track_gate(cand(capabilities=caps), 1)["missing"]


# --------------------------------------------------------------------------
# D. FAILURE TAXONOMY
# --------------------------------------------------------------------------
def test_f8_actor_ambiguity_exists_and_is_described():
    assert "F8" in G.FAILURE_CLASSES
    t = G.FAILURE_CLASSES["F8"]
    assert "multiple compromised actors" in t and "sharing" in t


def test_missing_actors_classifies_as_f8():
    caps = {c: "AVAILABLE" for c in G.ALL_CAPABILITIES}
    caps["actors"] = "UNAVAILABLE"
    assert "F8" in G.classify(G.assess(cand(capabilities=caps)))


def test_unacquired_dataset_classifies_as_f9():
    assert "F9" in G.classify(G.assess(cand(verification=V.DOCUMENTED_NOT_ACQUIRED)))


def test_missing_campaign_labels_classifies_as_f4():
    caps = {c: "AVAILABLE" for c in G.ALL_CAPABILITIES}
    caps["campaign_labels"] = "UNAVAILABLE"
    assert "F4" in G.classify(G.assess(cand(capabilities=caps)))


def test_registry_verdict_is_derived_not_asserted():
    a = {"x": G.assess(cand())}
    assert G.registry_verdict(a)["independent_incident_validation"] == "AVAILABLE"
    b = {"x": G.assess(cand(verification=V.DOCUMENTED_NOT_ACQUIRED))}
    assert G.registry_verdict(b)["independent_incident_validation"] == \
        "INDEPENDENT_INCIDENT_VALIDATION_UNAVAILABLE"


def test_registry_verdict_never_promotes_baseline_v2():
    assert G.registry_verdict({"x": G.assess(cand())})["baseline_v2"] == \
        "NOT_JUSTIFIED"


# --------------------------------------------------------------------------
# E. POPULATIONS — construction
# --------------------------------------------------------------------------
def test_three_families_are_declared():
    fams = {p.population for p in P.all_populations()}
    assert fams == {"A_duration", "B_multi_actor", "C_shared_infra"}


def test_duration_buckets_match_the_declared_set():
    vals = [p.value for p in P.family_a()]
    assert vals == [d for _b, d in P.DURATION_BUCKETS]


def test_family_b_has_one_campaign_at_every_actor_count():
    for p in P.family_b():
        _c, gt = P.build(p)
        assert len(gt.campaigns) == 1, p.value
        assert p.ideal_incidents == 1


def test_family_b_actor_count_matches_the_parameter():
    for p in P.family_b():
        corpus, _ = P.build(p)
        actors = {e.actor_value for e in corpus.events}
        assert len(actors) == p.value, p.value


def test_family_c_has_m_campaigns_with_disjoint_actors():
    for p in P.family_c():
        corpus, gt = P.build(p)
        assert len(gt.campaigns) == p.value
        by = {}
        for e in corpus.events:
            cid = gt.campaign_of.get(e.event_id)
            if cid:
                by.setdefault(cid, set()).add(e.actor_value)
        assert len(by) == p.value
        assert not set.intersection(*by.values()), "actors must be disjoint"


def test_families_b_and_c_are_structurally_adjacent():
    """If the input distinguished them, the ambiguity would not be real."""
    adj = P.adjacency_check()
    assert adj, "adjacency must be measured, not assumed"
    for n, v in adj.items():
        assert v["same_actor_host_structure"] is True, n


def test_every_population_is_tier_zero():
    for p in P.all_populations():
        corpus, _ = P.build(p)
        assert corpus.provenance.tier is Tier.TIER_0_SYNTHETIC


def test_population_results_may_not_be_called_external_validation():
    corpus, _ = P.build(P.family_b()[0])
    for claim in ("external validation of E-ACTOR-INFRA",
                  "generalization to enterprise environments"):
        with pytest.raises(SchemaViolation):
            assert_not_overclaimed(corpus.provenance, claim)


def test_population_rendering_is_deterministic():
    from packages.research.corpus.validation import corpus_fingerprint

    for p in P.all_populations()[:8]:
        a, ga = P.build(p)
        b, gb = P.build(p)
        assert corpus_fingerprint(a.events, ga) == corpus_fingerprint(b.events, gb)


# --------------------------------------------------------------------------
# F. POPULATION BEHAVIOUR — the two risks, as behaviour not anecdote
# --------------------------------------------------------------------------
def _arm(pop, name):
    corpus, gt = P.build(pop)
    arm = next(a for a in H.ARMS if a.name == name)
    run = H.run_arm(corpus, arm)
    return run, M.campaign(run, dict(gt.campaign_of),
                           set(gt.malicious_event_ids))


def test_actor_infra_false_separates_every_multi_actor_campaign():
    """R2 as a rate: N actors in ONE campaign yields N incidents."""
    for p in P.family_b():
        run, _c = _arm(p, "C_c1_actor_infra")
        assert len(run["incidents"]) == p.value, (
            f"{p.value} actors -> {len(run['incidents'])} incidents; "
            "expected one per actor")


def test_single_actor_campaign_is_never_split_by_the_actor_rule():
    p = next(x for x in P.family_b() if x.value == 1)
    run, _ = _arm(p, "C_c1_actor_infra")
    assert len(run["incidents"]) == 1


def test_arms_a_and_b_never_split_a_multi_actor_campaign():
    for p in P.family_b():
        for name in ("A_current", "B_c1"):
            run, _ = _arm(p, name)
            assert len(run["incidents"]) == 1, f"{name}/{p.value}"


def test_actor_infra_correctly_separates_shared_infrastructure_campaigns():
    """The population the rule exists for: M campaigns -> M incidents."""
    for p in P.family_c():
        run, c = _arm(p, "C_c1_actor_infra")
        assert len(run["incidents"]) == p.value
        assert c["mixed_incidents"] == 0, p.value


def test_arms_a_and_b_merge_every_shared_infrastructure_population():
    for p in P.family_c():
        for name in ("A_current", "B_c1"):
            _run, c = _arm(p, name)
            assert c["mixed_incidents"] == 1, f"{name}/{p.value}"


def test_the_two_populations_receive_identical_treatment():
    """The core finding: same input structure, opposite correctness."""
    for n in (2, 3, 4, 5):
        b = next(x for x in P.family_b() if x.value == n)
        c = next(x for x in P.family_c() if x.value == n)
        rb, _ = _arm(b, "C_c1_actor_infra")
        rc, _ = _arm(c, "C_c1_actor_infra")
        assert len(rb["incidents"]) == len(rc["incidents"]) == n, (
            "the rule splits by actor in both cases; only ground truth differs")


def test_campaign_recall_survives_in_both_families():
    for p in P.family_b() + P.family_c():
        for name in ARMS:
            _run, c = _arm(p, name)
            assert c["campaign_recall"] == 1.0, f"{p.spec.scenario_id}/{name}"


# --------------------------------------------------------------------------
# G. C1 LONG-CAMPAIGN BEHAVIOUR
# --------------------------------------------------------------------------
def test_c1_leaves_short_campaigns_untouched():
    for p in P.family_a():
        if p.value > 30:
            continue
        run, c = _arm(p, "B_c1")
        assert len(run["incidents"]) == 1, p.value
        assert c["campaign_recall"] == 1.0


def test_c1_fragments_but_does_not_lose_paired_stage_campaigns():
    """C1's cost here is FRAGMENTATION; recall survives when stages are paired."""
    for p in P.family_a():
        run, c = _arm(p, "B_c1")
        assert c["campaign_recall"] == 1.0, p.value
        if p.value > 30:
            assert len(run["incidents"]) > 1, p.value


def test_c1_never_leaves_a_temporal_violation():
    for p in P.all_populations():
        for name in ("B_c1", "C_c1_actor_infra"):
            run, _ = _arm(p, name)
            assert M.temporal(run)["max_span_violations"] == 0


def test_recall_loss_requires_stranding_below_min_events():
    """S10 lost recall because single-event stages fell below MIN_EVENTS.

    Family A pairs its stages, so splitting costs fragmentation but no recall —
    which localises the Phase 13 S10 finding to MIN_EVENTS, not duration.
    """
    from packages.research.corpus import synthetic as SYN

    s10 = SYN.SCENARIOS["S10_long_campaign"]
    assert all(len([e for e in s10.events if e.offset_hours == x.offset_hours]) == 1
               for x in s10.events), "S10 uses single-event stages"
    corpus, gt = SYN.render(s10)
    arm = next(a for a in H.ARMS if a.name == "B_c1")
    c = M.campaign(H.run_arm(corpus, arm), dict(gt.campaign_of),
                   set(gt.malicious_event_ids))
    assert c["campaign_recall"] < 1.0
    long_a = next(p for p in P.family_a() if p.value == 120)
    _run, ca = _arm(long_a, "B_c1")
    assert ca["campaign_recall"] == 1.0, "paired stages survive the same split"


# --------------------------------------------------------------------------
# H. ARTIFACT GATES
# --------------------------------------------------------------------------
def test_manifest_records_that_only_the_corpus_is_swept():
    m = _artifact("phase14_selection_manifest.json")
    assert m["claim_level"] == "TIER_0_CONTROLLED"
    assert "no rule parameter is swept" in m["frozen_config"]["swept"]
    assert m["no_test_time_tuning"] is True


def test_manifest_hash_matches_its_content():
    m = _artifact("phase14_selection_manifest.json")
    assert sha256_json(m["frozen_config"]) == m["frozen_config_sha256"]


def test_external_verdict_is_unavailable():
    inv = _artifact("inventory.json")
    assert inv["verdict"]["independent_incident_validation"] == \
        "INDEPENDENT_INCIDENT_VALIDATION_UNAVAILABLE"
    assert inv["verdict"]["datasets_usable_externally"] == []


def test_no_documented_candidate_reached_ready():
    inv = _artifact("inventory.json")
    for k, a in inv["assessments"].items():
        if a["candidate"]["verification"] != V.ACQUIRED_AND_VERIFIED.value:
            assert a["track1_c1"]["status"] == G.GateStatus.BLOCKED.value, k


def test_only_the_synthetic_corpus_is_track_ready():
    inv = _artifact("inventory.json")
    assert inv["verdict"]["track1_c1_ready"] == ["phase12.synthetic_ir"]


def test_baseline_v2_still_not_justified():
    inv = _artifact("inventory.json")
    assert inv["verdict"]["baseline_v2"] == "NOT_JUSTIFIED"


def test_population_artifact_is_tier_zero():
    p = _artifact("populations.json")
    assert p["claim_level"] == "TIER_0_CONTROLLED"


def test_population_artifact_records_the_adjacency_measurement():
    p = _artifact("populations.json")
    assert p["adjacency"]
    for n, v in p["adjacency"].items():
        assert v["same_actor_host_structure"] is True


def test_phase13_regression_has_no_mismatches():
    r = _artifact("regression.json")
    assert r["mismatches"] == [], r["mismatches"]
    assert r["scenarios"] == 25


# --------------------------------------------------------------------------
# I. POLICY AND BASELINE PROTECTION
# --------------------------------------------------------------------------
def test_unavailable_is_not_convertible_to_fail():
    caps = {c: "AVAILABLE" for c in G.ALL_CAPABILITIES}
    caps["actors"] = "UNAVAILABLE"
    g = G.track_gate(cand(capabilities=caps), 2)
    assert g["status"] != "FAIL"
    assert g["status"] == G.GateStatus.UNAVAILABLE.value


def test_blocked_is_not_convertible_to_pass():
    g = G.track_gate(cand(verification=V.DOCUMENTED_NOT_ACQUIRED), 1)
    assert g["status"] == G.GateStatus.BLOCKED.value
    assert g["status"] != G.GateStatus.READY.value


def test_actor_taxonomy_is_unchanged_from_phase_10():
    from packages.research.assembly.stage1 import edges as S1

    for token in ("unknown", "n/a", "null", "-", ""):
        assert S1._actor(token) is None
    assert S1._actor("  alice ") == "alice"


def test_missing_actor_still_never_triggers_suppression():
    from packages.research.assembly.stage1 import edges as S1

    fan = {"SRV": {"alice", "bob"}}
    assert S1.suppressed_reason(frozenset({("host", "SRV")}), None,
                                S1._actor("bob"), fan, S1.ACTOR_INFRA) is None


def test_actor_status_enum_intact():
    assert {s.value for s in ActorStatus} == {
        "KNOWN", "MISSING", "UNKNOWN", "CONFLICTING"}


def test_baseline_v1_untouched():
    # Scoped to this phase's OWN diff (base -> this phase's branch tip), not to
    # HEAD. Diffing HEAD made the guard blame this phase for a protected-file
    # change made by a LATER phase — Phase 18 deliberately changed
    # services/graph/incidents.py to resolve REL-01, and tripped seven of these
    # at once. Both endpoints are now fixed commits, so this asserts the
    # historical fact it always meant and stays true regardless of what follows.
    r = subprocess.run(["git", "diff", "--exit-code",
                        "sentinel-phase13-preregistered-assembly",
                        "sentinel-phase14-independent-incident-validation", "--",
                        "experiments/baseline_v1.yaml"],
                       cwd=_ROOT, capture_output=True, text=True)
    if "unknown revision" in r.stderr:
        pytest.skip("phase 13 branch unavailable")
    assert r.returncode == 0, r.stdout


def test_services_datasets_and_preregistration_unmodified():
    # Scoped to this phase's OWN diff (base -> this phase's branch tip), not to
    # HEAD. Diffing HEAD made the guard blame this phase for a protected-file
    # change made by a LATER phase — Phase 18 deliberately changed
    # services/graph/incidents.py to resolve REL-01, and tripped seven of these
    # at once. Both endpoints are now fixed commits, so this asserts the
    # historical fact it always meant and stays true regardless of what follows.
    r = subprocess.run(["git", "diff", "--name-only",
                        "sentinel-phase13-preregistered-assembly",
                        "sentinel-phase14-independent-incident-validation", "--",
                        "services/", "packages/datasets/",
                        "experiments/phase13_preregistration.yaml"],
                       cwd=_ROOT, capture_output=True, text=True)
    if "unknown revision" in r.stderr:
        pytest.skip("phase 13 branch unavailable")
    assert r.stdout.strip() == "", f"modified: {r.stdout}"
