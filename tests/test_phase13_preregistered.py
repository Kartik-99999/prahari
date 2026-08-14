#!/usr/bin/env python3
"""Phase 13 gates — the pre-registered assembly experiment.

The experiment's credibility rests on three things being true: the
pre-registration was not edited, no label reached the assembler, and the harness
would have noticed if either had happened. Most gates here test those, not the
result.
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

from packages.datasets.fingerprint import sha256_file, sha256_json  # noqa: E402
from packages.research.assembly import invariants as INV  # noqa: E402
from packages.research.corpus import synthetic as SYN  # noqa: E402
from packages.research.corpus.provenance import Tier, assert_not_overclaimed  # noqa: E402
from packages.research.corpus.schema import ActorStatus, SchemaViolation  # noqa: E402
from packages.research.corpus.validation import (  # noqa: E402
    LABEL_SYMBOLS,
    corpus_fingerprint,
)
from packages.research.evaluation import harness as H  # noqa: E402
from packages.research.evaluation import measures as M  # noqa: E402

OUT = _ROOT / "experiments" / "phase13"
PREREG = _ROOT / "experiments" / "phase13_preregistration.yaml"
LOCK = _ROOT / "experiments" / "phase12" / "preregistration.lock.json"
ARMS = ("A_current", "B_c1", "C_c1_actor_infra")
T0 = datetime(2026, 1, 1)
DAY = timedelta(days=1)


def _artifact(n):
    p = OUT / n
    if not p.exists():
        pytest.skip(f"{n} not generated")
    return json.loads(p.read_text())


def _scn(sid="S05_shared_host_disjoint_actors"):
    return SYN.render(SYN.SCENARIOS[sid])


# --------------------------------------------------------------------------
# A. PRE-REGISTRATION INTEGRITY
# --------------------------------------------------------------------------
def test_preregistration_hash_matches_the_phase12_lock():
    assert sha256_file(PREREG) == json.loads(LOCK.read_text())["sha256"], (
        "the locked pre-registration was edited; amendments must be NEW files")


def test_preregistration_hash_is_the_value_phase12_published():
    assert json.loads(LOCK.read_text())["sha256"].startswith("983d85f179cc3c76")


def test_experiment_refuses_to_run_on_a_hash_mismatch(tmp_path, monkeypatch):
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "p13", _ROOT / "scripts" / "phase13_experiment.py")
    p13 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(p13)
    fake = tmp_path / "prereg.yaml"
    fake.write_text("tampered: true\n")
    monkeypatch.setattr(p13, "PREREG", fake)
    with pytest.raises(p13.PreregistrationMismatch):
        p13.verify_prereg()


def test_preregistration_still_declares_all_six_hypotheses():
    text = PREREG.read_text()
    for h in ("H1", "H2", "H3", "H4", "H5", "H6"):
        assert f"id: {h}" in text
    assert "baseline_v2: NOT_JUSTIFIED" in text


# --------------------------------------------------------------------------
# B. CORPUS INTEGRITY
# --------------------------------------------------------------------------
def test_all_twenty_five_scenarios_present():
    assert len(SYN.SCENARIOS) == 25


def test_every_scenario_is_tier_zero():
    for sid, spec in SYN.SCENARIOS.items():
        corpus, _ = SYN.render(spec)
        assert corpus.provenance.tier is Tier.TIER_0_SYNTHETIC, sid


def test_phase13_results_may_not_be_called_external_validation():
    corpus, _ = _scn()
    for claim in ("external validation of C1", "generalization to production"):
        with pytest.raises(SchemaViolation):
            assert_not_overclaimed(corpus.provenance, claim)


def test_corpus_rendering_is_deterministic():
    for sid in list(SYN.SCENARIOS)[:8]:
        a, ga = SYN.render(SYN.SCENARIOS[sid])
        b, gb = SYN.render(SYN.SCENARIOS[sid])
        assert corpus_fingerprint(a.events, ga) == corpus_fingerprint(b.events, gb)


# --------------------------------------------------------------------------
# C. PRODUCTION-PATH ISOLATION
# --------------------------------------------------------------------------
def test_assembly_inputs_contain_no_label_fields():
    corpus, _gt = _scn()
    inp = H.build_inputs(corpus)
    for sym in LABEL_SYMBOLS:
        assert not hasattr(inp, sym), sym


def test_build_inputs_signature_admits_no_ground_truth():
    import inspect

    assert set(inspect.signature(H.build_inputs).parameters) == {"corpus"}


def test_poisoned_corpus_labels_do_not_reach_assembly_inputs():
    """The deliberate poison must be inert, and the test proves it is applied."""
    corpus, gt = _scn()
    poisoned = H.poisoned_corpus(corpus, gt)
    assert poisoned.events[0].campaign_id in ("A", "B", None), \
        "the poison must actually be attached, or this test proves nothing"
    inp = H.build_inputs(poisoned)
    flat = json.dumps({"e": {k: sorted(map(list, v)) for k, v in inp.entities.items()},
                       "u": inp.user_of}, default=str)
    assert "campaign_id" not in flat
    for cid in ("A", "B"):
        assert f'"{cid}"' not in json.dumps(inp.user_of, default=str)


def test_poisoned_corpus_produces_identical_assembly_to_the_clean_one():
    corpus, gt = _scn()
    clean = H.run_arm(corpus, H.ARMS[2])
    dirty = H.run_arm(H.poisoned_corpus(corpus, gt), H.ARMS[2])
    assert ([sorted(i["member_event_ids"]) for i in clean["incidents"]]
            == [sorted(i["member_event_ids"]) for i in dirty["incidents"]])


def test_harness_never_imports_the_ground_truth_type():
    """A source-text check would trip on the docstring; check the imports."""
    import ast
    import inspect

    tree = ast.parse(inspect.getsource(H))
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for a in node.names:
                assert a.name != "GroundTruth", f"harness imports {a.name}"
        if isinstance(node, ast.Import):
            for a in node.names:
                assert "GroundTruth" not in a.name


def test_only_the_mutation_helper_accepts_ground_truth():
    """The assembly entry points must take no ground-truth parameter at all."""
    import inspect

    for fn in (H.build_inputs, H.stage1_graph, H.run_arm, H.op3_guard_for):
        params = set(inspect.signature(fn).parameters)
        assert not (params & {"ground_truth", "gt", "campaign_of", "labels"}), \
            fn.__name__
    # the poison helper is the ONE place a label is deliberately handled
    assert "ground_truth" in inspect.signature(H.poisoned_corpus).parameters


# --------------------------------------------------------------------------
# D. ARM DEFINITION AND INPUT EQUALITY
# --------------------------------------------------------------------------
def test_exactly_three_preregistered_arms():
    assert [a.name for a in H.ARMS] == list(ARMS)


def test_arms_are_configured_as_preregistered():
    a, b, c = H.ARMS
    assert (a.stage1_rule, a.contract, a.op3) == (None, None, False)
    assert (b.stage1_rule, b.contract, b.op3) == (None, INV.MAX_SPAN, False)
    assert (c.stage1_rule, c.contract, c.op3) == ("E-ACTOR-INFRA", INV.MAX_SPAN, True)


def test_inputs_are_identical_across_arms_in_every_scenario():
    for sid, spec in SYN.SCENARIOS.items():
        corpus, _ = SYN.render(spec)
        fps = {a.name: H.run_arm(corpus, a)["fingerprint"] for a in H.ARMS}
        base = fps["A_current"]
        for name, f in fps.items():
            assert f == base, f"{sid}/{name}"


def test_every_arm_sees_the_whole_corpus_as_selected():
    corpus, _ = _scn()
    inp = H.build_inputs(corpus)
    assert inp.selected == set(inp.event_ids)
    assert len(inp.selected) == len(corpus.events)


def test_assembly_emits_no_event_outside_the_corpus():
    for sid, spec in list(SYN.SCENARIOS.items())[:10]:
        corpus, _ = SYN.render(spec)
        ids = {e.event_id for e in corpus.events}
        for arm in H.ARMS:
            run = H.run_arm(corpus, arm)
            produced = {e for i in run["incidents"] for e in i["member_event_ids"]}
            assert produced <= ids, sid


def test_assembly_never_mutates_timestamps_entities_or_actors():
    corpus, _ = _scn()
    before = H.build_inputs(corpus).fingerprint()
    for arm in H.ARMS:
        H.run_arm(corpus, arm)
    assert H.build_inputs(corpus).fingerprint() == before


# --------------------------------------------------------------------------
# E. C1 BOUNDARY (frozen from Phase 8)
# --------------------------------------------------------------------------
def _comp(day):
    return INV.Component((f"e{day}a", f"e{day}b"), frozenset({("host", "H")}),
                         T0 + day * DAY, T0 + day * DAY)


def test_c1_below_boundary_merges():
    assert len(INV.agglomerate([_comp(0), _comp(29)], 30 * DAY, INV.MAX_SPAN)) == 1


def test_c1_at_boundary_merges_inclusive():
    out = INV.agglomerate([_comp(0), _comp(30)], 30 * DAY, INV.MAX_SPAN)
    assert len(out) == 1 and out[0].span() == 30 * DAY


def test_c1_above_boundary_refuses():
    assert len(INV.agglomerate([_comp(0), _comp(31)], 30 * DAY, INV.MAX_SPAN)) == 2


def test_c1_guarantees_no_incident_exceeds_max_span():
    for sid, spec in SYN.SCENARIOS.items():
        corpus, _ = SYN.render(spec)
        for arm in H.ARMS[1:]:
            run = H.run_arm(corpus, arm)
            assert M.temporal(run)["max_span_violations"] == 0, f"{sid}/{arm.name}"


# --------------------------------------------------------------------------
# F. ACTOR SEMANTICS UNDER ASSEMBLY
# --------------------------------------------------------------------------
def test_missing_actor_scenario_never_triggers_suppression():
    corpus, _ = _scn("S14_actor_missing")
    inp = H.build_inputs(corpus)
    missing = [e for e in corpus.events
               if e.actor_status == ActorStatus.MISSING.value]
    assert missing, "fixture must actually contain missing actors"
    _g, _k, suppressed = H.stage1_graph(inp, "E-ACTOR-INFRA")
    ids = {e.event_id for e in missing}
    for s in suppressed:
        assert not (ids & {s["a"], s["b"]}), \
            "a MISSING actor must never satisfy 'distinct actor'"


def test_unknown_placeholder_scenario_never_triggers_suppression():
    corpus, _ = _scn("S15_actor_unknown_placeholder")
    inp = H.build_inputs(corpus)
    unknown = {e.event_id for e in corpus.events
               if e.actor_status == ActorStatus.UNKNOWN.value}
    assert unknown
    _g, _k, suppressed = H.stage1_graph(inp, "E-ACTOR-INFRA")
    for s in suppressed:
        assert not (unknown & {s["a"], s["b"]})


def test_actor_value_is_none_for_every_non_known_event():
    for sid in ("S14_actor_missing", "S15_actor_unknown_placeholder"):
        corpus, _ = SYN.render(SYN.SCENARIOS[sid])
        for e in corpus.events:
            if e.actor_status != ActorStatus.KNOWN.value:
                assert e.actor_value is None, sid


def test_shared_host_disjoint_actors_is_separated_by_arm_c():
    corpus, gt = _scn("S05_shared_host_disjoint_actors")
    a = M.campaign(H.run_arm(corpus, H.ARMS[0]), gt.campaign_of,
                   set(gt.malicious_event_ids))
    c = M.campaign(H.run_arm(corpus, H.ARMS[2]), gt.campaign_of,
                   set(gt.malicious_event_ids))
    assert a["mixed_incidents"] >= 1
    assert c["mixed_incidents"] == 0


def test_entity_identical_campaigns_are_not_separable_by_any_arm():
    corpus, gt = _scn("S24_shared_host_and_user")
    for arm in H.ARMS:
        c = M.campaign(H.run_arm(corpus, arm), gt.campaign_of,
                       set(gt.malicious_event_ids))
        assert c["mixed_incidents"] == 1, \
            "no label-free rule can separate entity-identical campaigns"


# --------------------------------------------------------------------------
# G. MEASURES
# --------------------------------------------------------------------------
def test_incident_classification():
    co = {"a": "A", "b": "B"}
    assert M.classify_incident(["a", "x"], co) == M.PURE
    assert M.classify_incident(["a", "b"], co) == M.MIXED
    assert M.classify_incident(["x", "y"], co) == M.BENIGN


def test_campaign_recall_is_event_based_not_incident_based():
    run = {"incidents": [{"member_event_ids": ["a1"]}],
           "inputs": type("I", (), {"ts": {"a1": T0, "a2": T0}})()}
    c = M.campaign(run, {"a1": "A", "a2": "A"}, {"a1", "a2"})
    assert c["campaign_recall"] == 0.5


def test_contamination_counts_benign_events_in_campaign_incidents():
    run = {"incidents": [{"member_event_ids": ["a1", "b1", "b2"]}],
           "inputs": type("I", (), {"ts": {}})()}
    c = M.campaign(run, {"a1": "A"}, {"a1"})
    assert c["cross_campaign_contamination"] == 2


def test_purity_distribution_reports_the_declared_quantiles():
    run = {"incidents": [{"member_event_ids": ["m1", "m2"]},
                         {"member_event_ids": ["b1", "b2"]}]}
    p = M.purity(run, {"m1", "m2"})["purity"]
    assert p["max"] == 1.0 and p["min"] == 0.0
    assert p["frac_eq_100"] == 0.5
    for k in ("mean", "median", "p25", "p75", "p90"):
        assert k in p


def test_pareto_identical_arms_do_not_dominate():
    v = {"campaign_recall": 1.0, "cross_campaign_contamination": 0,
         "incidents_reviewed": 2, "events_reviewed": 4, "purity_mean": 1.0}
    assert M.dominates(v, dict(v))["dominates"] is False


def test_pareto_strict_improvement_dominates():
    a = {"campaign_recall": 1.0, "cross_campaign_contamination": 0,
         "incidents_reviewed": 2, "events_reviewed": 4, "purity_mean": 1.0}
    b = dict(a, cross_campaign_contamination=5)
    assert M.dominates(a, b)["dominates"] is True
    assert M.dominates(b, a)["dominates"] is False


def test_pareto_status_labels_incomparable_arms():
    a = {"campaign_recall": 1.0, "cross_campaign_contamination": 0,
         "incidents_reviewed": 9, "events_reviewed": 4, "purity_mean": 1.0}
    b = {"campaign_recall": 1.0, "cross_campaign_contamination": 5,
         "incidents_reviewed": 2, "events_reviewed": 4, "purity_mean": 1.0}
    st = M.pareto_status({"a": a, "b": b})
    assert all(v["status"] == "NON_DOMINATED" for v in st.values())
    assert "INCOMPARABLE" in st["a"]["note"]


def test_tradeoff_reports_both_directions():
    base = {"work": {"incidents_reviewed": 2},
            "camp": {"cross_campaign_contamination": 10, "mixed_incidents": 2,
                     "campaign_recall": 1.0}}
    cand = {"work": {"incidents_reviewed": 5},
            "camp": {"cross_campaign_contamination": 1, "mixed_incidents": 0,
                     "campaign_recall": 1.0}}
    t = M.tradeoff(base, cand)
    assert t["additional_incidents"] == 3
    assert t["contaminated_events_prevented"] == 9
    assert t["contaminated_events_per_added_incident"] == 3.0
    assert t["mixed_incidents_prevented"] == 2


def test_coverage_frontier_marks_unreached_targets():
    run = {"incidents": [{"member_event_ids": ["b1", "b2"]}]}
    f = M.coverage_frontier(run, {"m1"}, {"m1": "A"}, targets=(0.5,))
    assert f["0.5"]["reached"] is False


# --------------------------------------------------------------------------
# H. REPRODUCIBILITY
# --------------------------------------------------------------------------
def test_deterministic_rerun_produces_identical_incidents():
    for sid, spec in list(SYN.SCENARIOS.items())[:10]:
        corpus, _ = SYN.render(spec)
        for arm in H.ARMS:
            a = sha256_json([sorted(i["member_event_ids"])
                             for i in H.run_arm(corpus, arm)["incidents"]])
            b = sha256_json([sorted(i["member_event_ids"])
                             for i in H.run_arm(corpus, arm)["incidents"]])
            assert a == b, f"{sid}/{arm.name}"


def test_input_order_does_not_change_the_result():
    import random

    for sid in ("S05_shared_host_disjoint_actors", "S08_benign_bridge",
                "S18_transitive_chain"):
        corpus, _ = SYN.render(SYN.SCENARIOS[sid])
        base = {a.name: sha256_json([sorted(i["member_event_ids"])
                                     for i in H.run_arm(corpus, a)["incidents"]])
                for a in H.ARMS}
        for seed in (0, 1, 2, 3, 4):
            shuffled = list(corpus.events)
            random.Random(seed).shuffle(shuffled)

            class _C:
                pass
            c = _C()
            c.events = tuple(shuffled)
            c.corpus_id = corpus.corpus_id
            c.provenance = corpus.provenance
            for a in H.ARMS:
                sig = sha256_json([sorted(i["member_event_ids"])
                                   for i in H.run_arm(c, a)["incidents"]])
                assert sig == base[a.name], f"{sid}/{a.name}/seed{seed}"


# --------------------------------------------------------------------------
# I. ARTIFACT GATES
# --------------------------------------------------------------------------
def test_results_record_the_tier_zero_claim_level():
    d = _artifact("results.json")
    assert d["claim_level"] == "TIER_0_CONTROLLED"
    assert "NOT external validation" in d["claim_level_note"]


def test_results_verified_the_preregistration_hash():
    d = _artifact("results.json")
    assert d["preregistration"]["match"] is True


def test_all_twenty_five_scenarios_were_executed():
    d = _artifact("results.json")
    assert len(d["scenarios"]) == 25
    for sid, r in d["scenarios"].items():
        assert set(r["arms"]) == set(ARMS), sid


def test_inputs_were_identical_across_arms_in_the_published_run():
    d = _artifact("results.json")
    for sid, r in d["scenarios"].items():
        assert r["inputs_identical_across_arms"] is True, sid


def test_c1_arms_recorded_zero_temporal_violations():
    d = _artifact("results.json")
    for sid, r in d["scenarios"].items():
        for a in ("B_c1", "C_c1_actor_infra"):
            assert r["arms"][a]["temporal"]["max_span_violations"] == 0, f"{sid}/{a}"


def test_h1_through_h5_have_recorded_outcomes():
    d = _artifact("results.json")
    for h in ("H1", "H2", "H3", "H4", "H5", "H6"):
        assert d["hypotheses"][h]["outcome"], h


def test_h6_is_not_applicable_and_does_not_overwrite_phase11():
    d = _artifact("results.json")
    h6 = d["hypotheses"]["H6"]
    assert h6["outcome"] == "NOT_APPLICABLE"
    assert "REFUTED" in h6["reason"], \
        "Phase 11's real-world calibration refutation must stand"


def test_mutation_harness_missed_nothing():
    m = _artifact("mutations.json")
    assert m["missed"] == 0
    assert any(x["verdict"] == "CAUGHT" for x in m["mutations"]), \
        "at least one guard must actually fire, or the harness proves nothing"


def test_mutation_harness_caught_the_poisoned_module():
    m = _artifact("mutations.json")
    poisoned = [x for x in m["mutations"] if "module names" in x["mutation"]]
    assert poisoned and poisoned[0]["verdict"] == "CAUGHT"


# --------------------------------------------------------------------------
# J. POLICY PROTECTION
# --------------------------------------------------------------------------
def test_baseline_v2_remains_not_justified():
    inv = json.loads((_ROOT / "experiments" / "phase12" / "inventory.json").read_text())
    assert inv["verdict"]["baseline_v2"] == "NOT_JUSTIFIED", \
        "TIER 0 success may not promote baseline-v2"


def test_public_incident_corpus_still_unavailable():
    inv = json.loads((_ROOT / "experiments" / "phase12" / "inventory.json").read_text())
    assert inv["verdict"]["public_incident_corpus"] == \
        "PUBLIC_INCIDENT_CORPUS_UNAVAILABLE"


def test_baseline_v1_untouched():
    # Scoped to this phase's OWN diff (base -> this phase's branch tip), not to
    # HEAD. Diffing HEAD made the guard blame this phase for a protected-file
    # change made by a LATER phase — Phase 18 deliberately changed
    # services/graph/incidents.py to resolve REL-01, and tripped seven of these
    # at once. Both endpoints are now fixed commits, so this asserts the
    # historical fact it always meant and stays true regardless of what follows.
    r = subprocess.run(["git", "diff", "--exit-code",
                        "sentinel-phase12-incident-corpus",
                        "sentinel-phase13-preregistered-assembly", "--",
                        "experiments/baseline_v1.yaml"],
                       cwd=_ROOT, capture_output=True, text=True)
    if "unknown revision" in r.stderr:
        pytest.skip("phase 12 branch unavailable")
    assert r.returncode == 0, r.stdout


def test_services_dataset_layer_and_preregistration_unmodified():
    # Scoped to this phase's OWN diff (base -> this phase's branch tip), not to
    # HEAD. Diffing HEAD made the guard blame this phase for a protected-file
    # change made by a LATER phase — Phase 18 deliberately changed
    # services/graph/incidents.py to resolve REL-01, and tripped seven of these
    # at once. Both endpoints are now fixed commits, so this asserts the
    # historical fact it always meant and stays true regardless of what follows.
    r = subprocess.run(["git", "diff", "--name-only",
                        "sentinel-phase12-incident-corpus",
                        "sentinel-phase13-preregistered-assembly", "--",
                        "services/", "packages/datasets/",
                        "experiments/phase13_preregistration.yaml"],
                       cwd=_ROOT, capture_output=True, text=True)
    if "unknown revision" in r.stderr:
        pytest.skip("phase 12 branch unavailable")
    assert r.stdout.strip() == "", f"modified: {r.stdout}"
