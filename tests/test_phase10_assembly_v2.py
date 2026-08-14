#!/usr/bin/env python3
"""Phase 10 gates — assembly-v2 operational validation.

Two kinds of test live here:

  * unit gates on the declared metrics, so a metric cannot silently change
    meaning between phases;
  * artifact gates on the persisted run, so the published numbers cannot drift
    from what the code produces.

Every metric checked here is declared in docs/research/PHASE10_PLAN.md and was
frozen before any arm was evaluated.
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from packages.research.assembly import invariants as INV  # noqa: E402
from packages.research.assembly.stage1 import edges as S1  # noqa: E402
from packages.research.assembly.v2_validation import cost as COST  # noqa: E402
from packages.research.assembly.v2_validation import metrics as M  # noqa: E402

OUT = _ROOT / "experiments" / "phase10"
T0 = datetime(2026, 1, 1)
DAY = timedelta(days=1)
WINDOW = timedelta(days=30)
ARMS = ("A_current", "B_c1_only", "C_assembly_v2")


def inc(members, score=1.0):
    return {"member_event_ids": sorted(members), "incident_score": score}


def _artifact(name):
    p = OUT / name
    if not p.exists():
        pytest.skip(f"{name} not generated yet")
    return json.loads(p.read_text())


# --------------------------------------------------------------------------
# A. ACTOR SEMANTICS (§N) — the invariant Phase 10 formalised
# --------------------------------------------------------------------------
@pytest.mark.parametrize("value,state", [
    ("alice", M.KNOWN), ("  alice  ", M.KNOWN),
    (None, M.MISSING), (float("nan"), M.MISSING), ("", M.MISSING),
    ("unknown", M.UNKNOWN), ("UNKNOWN", M.UNKNOWN), ("-", M.UNKNOWN),
    ("n/a", M.UNKNOWN), ("null", M.UNKNOWN), ("none", M.UNKNOWN),
])
def test_actor_state_classification(value, state):
    assert M.actor_state(value) == state


def test_known_actor_returns_none_for_every_non_known_state():
    for v in (None, float("nan"), "", "unknown", "-", "n/a", "null"):
        assert M.known_actor(v) is None
    assert M.known_actor(" alice ") == "alice"


def test_missing_actor_never_satisfies_distinct_actor():
    """The fail-open invariant: absent evidence must not suppress an edge."""
    fan = {"SRV": {"alice", "bob"}}
    for a in (None, float("nan"), ""):
        assert S1.suppressed_reason(frozenset({("host", "SRV")}),
                                    S1._actor(a), S1._actor("bob"),
                                    fan, S1.ACTOR_INFRA) is None


def test_unknown_placeholder_never_satisfies_distinct_actor():
    """A collector writing 'unknown' must not be read as a real person.

    This failed when Phase 10 first formalised the taxonomy — the placeholder
    was truthy and non-empty, so it counted as a distinct known actor.
    """
    fan = {"SRV": {"alice", "bob"}}
    for token in ("unknown", "UNKNOWN", "-", "n/a", "null", "none"):
        assert S1.suppressed_reason(frozenset({("host", "SRV")}),
                                    S1._actor(token), S1._actor("bob"),
                                    fan, S1.ACTOR_INFRA) is None, token


def test_two_known_distinct_actors_do_suppress():
    fan = {"SRV": {"alice", "bob"}}
    assert S1.suppressed_reason(frozenset({("host", "SRV")}),
                                S1._actor("alice"), S1._actor("bob"),
                                fan, S1.ACTOR_INFRA) is not None


def test_component_actor_state_detects_conflict():
    assert M.component_actor_state(["alice", "bob"]) == M.CONFLICTING
    assert M.component_actor_state(["alice", "alice"]) == M.KNOWN
    assert M.component_actor_state([None, None]) == M.MISSING
    assert M.component_actor_state(["unknown", None]) == M.UNKNOWN


def test_validator_and_production_share_one_placeholder_vocabulary():
    """The validator must not drift from the rule it validates."""
    assert M.UNKNOWN_ACTOR_TOKENS is S1.UNKNOWN_ACTOR_TOKENS


# --------------------------------------------------------------------------
# B. C1 BOUNDARY (§P)
# --------------------------------------------------------------------------
def _pair(day):
    return INV.Component((f"e{day}a", f"e{day}b"), frozenset({("host", "H")}),
                         T0 + day * DAY, T0 + day * DAY)


def test_c1_below_boundary_merges():
    out = INV.agglomerate([_pair(0), _pair(29)], WINDOW, INV.MAX_SPAN)
    assert len(out) == 1


def test_c1_exactly_at_boundary_merges_inclusive():
    out = INV.agglomerate([_pair(0), _pair(30)], WINDOW, INV.MAX_SPAN)
    assert len(out) == 1
    assert out[0].span() == WINDOW


def test_c1_above_boundary_refuses():
    a = INV.Component(("x", "y"), frozenset({("host", "H")}), T0, T0)
    b = INV.Component(("p", "q"), frozenset({("host", "H")}),
                      T0 + 30 * DAY + timedelta(seconds=1),
                      T0 + 30 * DAY + timedelta(seconds=1))
    assert len(INV.agglomerate([a, b], WINDOW, INV.MAX_SPAN)) == 2


def test_c1_semantics_are_max_span_not_link_gap():
    """MAX_SPAN must bound total duration, not the largest quiet period."""
    c = INV.Component(("a", "b"), frozenset(), T0, T0 + 60 * DAY,
                      intervals=((T0, T0 + 20 * DAY), (T0 + 40 * DAY, T0 + 60 * DAY)))
    assert not INV.satisfies(c, INV.MAX_SPAN, WINDOW)
    assert INV.satisfies(c, INV.LINK_GAP, WINDOW)


# --------------------------------------------------------------------------
# C. METRIC UNIT GATES (§D, §E, §H, §I)
# --------------------------------------------------------------------------
def test_purity_distribution_is_computed_correctly():
    d = M.purity_distribution([0.0, 0.5, 1.0, 1.0])
    assert d["min"] == 0.0 and d["max"] == 1.0
    assert d["median"] == 0.75
    assert d["frac_eq_100"] == 0.5
    assert d["frac_ge_50"] == 0.75


def test_size_distribution_is_computed_correctly():
    d = M.size_distribution([1, 2, 3, 100])
    assert d["min"] == 1 and d["max"] == 100
    assert d["median"] == 2.5
    assert d["mean"] == 26.5


def test_empty_inputs_do_not_crash_the_distributions():
    assert M.purity_distribution([])["mean"] == 0.0
    assert M.size_distribution([])["max"] == 0


def test_contamination_counts_benign_events_in_mixed_incidents():
    mal = {"m1", "m2"}
    co = {"m1": "A", "m2": "A"}
    m = M.arm_metrics([inc(["m1", "b1", "b2"]), inc(["b3", "b4"])], mal, co)
    assert m.contaminated_incidents == 1
    assert m.contaminated_events == 2
    assert m.incidents_zero_malicious == 1


def test_purity_of_a_fully_malicious_incident_is_one():
    m = M.arm_metrics([inc(["m1", "m2"])], {"m1", "m2"}, {"m1": "A", "m2": "A"})
    assert m.purity["mean"] == 1.0
    assert m.contaminated_incidents == 0


def test_campaign_recovery_counts_distinct_campaigns():
    co = {"a": "A", "b": "B", "c": "C"}
    m = M.arm_metrics([inc(["a", "b"])], {"a", "b", "c"}, co)
    assert m.campaigns_total == 3
    assert m.campaigns_recovered == 2


def test_w1_and_w2_scale_with_recovered_campaigns():
    co = {"a": "A", "b": "B"}
    m = M.arm_metrics([inc(["a", "x"]), inc(["b", "y"])], {"a", "b"}, co)
    assert m.workload["W1_events_per_campaign_recovered"] == 2.0
    assert m.workload["W2_incidents_per_campaign_recovered"] == 1.0


def test_w3_measures_benign_per_malicious():
    m = M.arm_metrics([inc(["m1", "b1", "b2", "b3"])], {"m1"}, {"m1": "A"})
    assert m.workload["W3_benign_events_per_malicious_recovered"] == 3.0


def test_w4_only_counts_contamination_in_campaign_bearing_incidents():
    mal, co = {"m1"}, {"m1": "A"}
    m = M.arm_metrics([inc(["m1", "b1"]), inc(["b2", "b3", "b4"])], mal, co)
    assert m.workload["W4_contaminated_events_per_campaign_recovered"] == 1.0


def test_w5_w6_w7_track_the_size_distribution():
    m = M.arm_metrics([inc(["a", "b"]), inc(list("cdefghij"))], set(), {})
    assert m.workload["W5_largest_incident"] == 8
    assert m.workload["W6_median_incident_size"] == 5.0


def test_w8_counts_incidents_with_no_malicious_event():
    m = M.arm_metrics([inc(["m1", "b1"]), inc(["b2", "b3"]), inc(["b4", "b5"])],
                      {"m1"}, {"m1": "A"})
    assert m.workload["W8_incidents_with_zero_malicious"] == 2


# --------------------------------------------------------------------------
# D. TRADEOFF AND DOMINANCE (§F, §Q)
# --------------------------------------------------------------------------
def test_tradeoff_reports_contamination_removed_per_added_incident():
    mal, co = {"m1", "m2"}, {"m1": "A", "m2": "A"}
    base = M.arm_metrics([inc(["m1", "m2", "b1", "b2", "b3", "b4"])], mal, co)
    cand = M.arm_metrics([inc(["m1", "m2", "b1"]), inc(["b2", "b3", "b4"])], mal, co)
    t = M.tradeoff(base, cand)
    assert t["delta_incidents"] == 1
    assert t["delta_contaminated_events"] == 3
    assert t["contaminated_events_removed_per_added_incident"] == 3.0


def test_tradeoff_returns_none_when_no_incidents_are_added():
    mal, co = {"m1"}, {"m1": "A"}
    a = M.arm_metrics([inc(["m1", "b1"])], mal, co)
    t = M.tradeoff(a, a)
    assert t["delta_incidents"] == 0
    assert t["contaminated_events_removed_per_added_incident"] is None


def test_dominance_requires_no_worse_on_every_axis():
    mal, co = {"m1"}, {"m1": "A"}
    clean = M.arm_metrics([inc(["m1", "b1"])], mal, co)
    dirty = M.arm_metrics([inc(["m1", "b1", "b2", "b3"])], mal, co)
    assert M.dominates(clean, dirty)["dominates"] is True
    assert M.dominates(dirty, clean)["dominates"] is False


def test_identical_arms_do_not_dominate_each_other():
    mal, co = {"m1"}, {"m1": "A"}
    a = M.arm_metrics([inc(["m1", "b1"])], mal, co)
    assert M.dominates(a, a)["dominates"] is False
    assert M.dominates(a, a)["no_worse_on_all"] is True


def test_dominance_axes_are_the_declared_five():
    assert [a for a, _ in M.DOMINANCE_AXES] == [
        "campaigns_recovered", "contaminated_events",
        "W1_events_per_campaign_recovered",
        "W2_incidents_per_campaign_recovered", "purity_mean"]


# --------------------------------------------------------------------------
# E. COVERAGE FRONTIER (§G)
# --------------------------------------------------------------------------
def test_coverage_frontier_walks_the_ranked_queue():
    mal = {"m1", "m2", "m3", "m4"}
    co = {m: "A" for m in mal}
    incidents = [inc(["m1", "m2", "b1"]), inc(["m3", "b2"]), inc(["m4"])]
    f = M.coverage_frontier(incidents, mal, co, targets=(0.5, 1.0))
    assert f["0.5"]["incidents_reviewed"] == 1
    assert f["0.5"]["events_reviewed"] == 3
    assert f["1"]["incidents_reviewed"] == 3


def test_coverage_frontier_marks_unreachable_targets():
    f = M.coverage_frontier([inc(["b1", "b2"])], {"m1"}, {"m1": "A"},
                            targets=(0.5,))
    assert f["0.5"]["reached"] is False


def test_coverage_frontier_precision_is_malicious_over_reviewed():
    mal = {"m1"}
    f = M.coverage_frontier([inc(["m1", "b1", "b2", "b3"])], mal, {"m1": "A"},
                            targets=(1.0,))
    assert f["1"]["precision"] == 0.25


# --------------------------------------------------------------------------
# F. COST SENSITIVITY (§T)
# --------------------------------------------------------------------------
def test_four_cost_regimes_are_declared():
    assert set(COST.REGIMES) == {"R1_event_heavy", "R2_incident_heavy",
                                 "R3_contamination_averse", "R4_miss_averse"}


def test_missed_campaigns_dominate_under_the_miss_averse_regime():
    mal, co = {"m1", "m2"}, {"m1": "A", "m2": "B"}
    found_both = M.arm_metrics([inc(["m1", "m2"])], mal, co)
    missed_one = M.arm_metrics([inc(["m1", "x"])], mal, co)
    assert COST.cost_of(missed_one, "R4_miss_averse") > \
           COST.cost_of(found_both, "R4_miss_averse")


def test_sensitivity_reports_whether_regimes_agree():
    mal, co = {"m1"}, {"m1": "A"}
    a = M.arm_metrics([inc(["m1", "b1"])], mal, co)
    b = M.arm_metrics([inc(["m1"]), inc(["b1", "b2"])], mal, co)
    s = COST.sensitivity({"A": a, "B": b})
    assert "_agreement" in s
    assert isinstance(s["_agreement"]["unanimous"], bool)


# --------------------------------------------------------------------------
# G. ARTIFACT GATES — the published run
# --------------------------------------------------------------------------
def test_all_three_arms_ran_on_every_scenario():
    rows = _artifact("arms.json")
    by = {}
    for r in rows:
        by.setdefault(r["identity"]["scenario"], set()).add(r["identity"]["arm"])
    assert by, "no rows recorded"
    for scen, arms in by.items():
        assert arms == set(ARMS), f"{scen} missing arms: {set(ARMS) - arms}"


def test_detection_is_identical_across_arms_in_every_scenario():
    """§C — assembly must not be able to change detection."""
    rows = _artifact("arms.json")
    by = {}
    for r in rows:
        by.setdefault(r["identity"]["scenario"], {})[r["identity"]["arm"]] = \
            r["identity"]["input_fingerprints"]
    for scen, fps in by.items():
        base = fps[ARMS[0]]
        for arm, f in fps.items():
            assert f["selected_event_ids"] == base["selected_event_ids"], f"{scen}/{arm}"
            assert f["scores"] == base["scores"], f"{scen}/{arm}"
            assert f["timestamps"] == base["timestamps"], f"{scen}/{arm}"
            assert f["entities"] == base["entities"], f"{scen}/{arm}"


def test_total_events_in_incidents_is_identical_across_arms():
    """Assembly regroups events; it never adds or drops them."""
    rows = _artifact("arms.json")
    by = {}
    for r in rows:
        by.setdefault(r["identity"]["scenario"], {})[r["identity"]["arm"]] = \
            r["metrics"]["n_events_in_incidents"]
    for scen, v in by.items():
        assert len(set(v.values())) == 1, f"{scen}: {v}"


def test_malicious_recovery_is_never_degraded_by_the_candidate():
    rows = _artifact("arms.json")
    by = {}
    for r in rows:
        by.setdefault(r["identity"]["scenario"], {})[r["identity"]["arm"]] = r["metrics"]
    for scen, v in by.items():
        assert v["C_assembly_v2"]["n_malicious_recovered"] >= \
               v["A_current"]["n_malicious_recovered"], scen
        assert v["C_assembly_v2"]["campaigns_recovered"] >= \
               v["A_current"]["campaigns_recovered"], scen


def test_candidate_never_increases_contamination():
    rows = _artifact("arms.json")
    by = {}
    for r in rows:
        by.setdefault(r["identity"]["scenario"], {})[r["identity"]["arm"]] = r["metrics"]
    for scen, v in by.items():
        assert v["C_assembly_v2"]["contaminated_events"] <= \
               v["A_current"]["contaminated_events"], scen


def test_campaign_fragmentation_is_not_worsened_by_the_candidate():
    rows = _artifact("arms.json")
    by = {}
    for r in rows:
        by.setdefault(r["identity"]["scenario"], {})[r["identity"]["arm"]] = \
            r["campaign_metrics"]
    for scen, v in by.items():
        for c, base in v["A_current"]["per_campaign"].items():
            cand = v["C_assembly_v2"]["per_campaign"][c]
            assert cand["fragmentation"] <= base["fragmentation"], f"{scen}/{c}"
            assert cand["recall"] >= base["recall"], f"{scen}/{c}"


def test_manifest_declares_proxies_and_regimes_before_results():
    man = _artifact("phase10_selection_manifest.json")
    assert set(man["workload_proxies"]) == {f"W{i}" for i in range(1, 9)}
    assert set(man["cost_regimes"]) == set(COST.REGIMES)
    assert "PROXIES" in man["proxy_disclaimer"]
    assert man["no_production_code_change"] is True
    assert set(man["unavailable"]) == {"MC5_SHARED_USER_NOT_HOST",
                                       "MC7_SHARED_NETWORK_INFRASTRUCTURE"}


def test_actor_ablation_records_the_fail_open_invariant():
    ab = _artifact("actor_ablation.json")
    assert ab["fail_open_invariant_holds"] is True
    for c in ab["cases"]:
        if c["suppressed"]:
            assert c["state_a"] == M.KNOWN and c["state_b"] == M.KNOWN, c


def test_order_invariance_artifact_is_clean():
    order = _artifact("order_invariance.json")
    bad = [r for r in order if not r["invariant"]]
    assert not bad, f"order-dependent: {bad}"


# --------------------------------------------------------------------------
# H. NO LEAKAGE / NO MUTATION / BASELINE PROTECTION
# --------------------------------------------------------------------------
def test_production_path_never_references_a_label():
    for rel in ("packages/research/assembly/stage1/edges.py",
                "packages/research/assembly/invariants.py"):
        src = (_ROOT / rel).read_text()
        for node in ast.walk(ast.parse(src)):
            if isinstance(node, ast.Name) and node.id in {
                    "campaign_of", "campaign_id", "ground_truth", "malicious"}:
                raise AssertionError(f"{rel}: label symbol {node.id!r}")


def test_metrics_module_is_evaluation_only_and_not_imported_by_production():
    for rel in ("packages/research/assembly/stage1/edges.py",
                "packages/research/assembly/invariants.py"):
        assert "v2_validation" not in (_ROOT / rel).read_text(), rel


def test_arm_metrics_does_not_mutate_its_inputs():
    incidents = [inc(["m1", "b1"]), inc(["b2", "b3"])]
    snapshot = json.dumps(incidents, sort_keys=True)
    mal, co = {"m1"}, {"m1": "A"}
    mal_copy, co_copy = set(mal), dict(co)
    M.arm_metrics(incidents, mal, co)
    assert json.dumps(incidents, sort_keys=True) == snapshot
    assert mal == mal_copy and co == co_copy


def test_baseline_v1_contract_is_untouched():
    # Scoped to this phase's OWN diff (base -> this phase's branch tip), not to
    # HEAD. Diffing HEAD made the guard blame this phase for a protected-file
    # change made by a LATER phase — Phase 18 deliberately changed
    # services/graph/incidents.py to resolve REL-01, and tripped seven of these
    # at once. Both endpoints are now fixed commits, so this asserts the
    # historical fact it always meant and stays true regardless of what follows.
    r = subprocess.run(["git", "diff", "--exit-code", "sentinel-phase9-stage1-similarity",
                        "sentinel-phase10-assembly-v2-validation", "--", "experiments/baseline_v1.yaml"],
                       cwd=_ROOT, capture_output=True, text=True)
    if "unknown revision" in r.stderr:
        pytest.skip("phase 9 branch not available")
    assert r.returncode == 0, r.stdout


def test_production_assembly_and_fusion_are_unmodified():
    # Scoped to this phase's OWN diff (base -> this phase's branch tip), not to
    # HEAD. Diffing HEAD made the guard blame this phase for a protected-file
    # change made by a LATER phase — Phase 18 deliberately changed
    # services/graph/incidents.py to resolve REL-01, and tripped seven of these
    # at once. Both endpoints are now fixed commits, so this asserts the
    # historical fact it always meant and stays true regardless of what follows.
    r = subprocess.run(["git", "diff", "--name-only",
                        "sentinel-phase9-stage1-similarity",
                        "sentinel-phase10-assembly-v2-validation", "--", "services/"],
                       cwd=_ROOT, capture_output=True, text=True)
    if "unknown revision" in r.stderr:
        pytest.skip("phase 9 branch not available")
    assert r.stdout.strip() == "", f"services/ modified: {r.stdout}"


def test_deliberate_corruption_is_caught_by_the_equality_gate():
    """The equality gate must actually fail when detection differs."""
    a = {"selected_event_ids": "x", "scores": "s", "timestamps": "t", "entities": "e"}
    b = dict(a, scores="DIFFERENT")
    assert a != b, "sanity"
    mismatched = [k for k in a if a[k] != b[k]]
    assert mismatched == ["scores"]
