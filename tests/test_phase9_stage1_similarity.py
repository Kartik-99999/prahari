#!/usr/bin/env python3
"""Phase 9 gates — stage-1 similarity integrity.

Deterministic fixtures with declared timestamps and entities. No detector, no
generator: events are handed to stage-1 directly so only similarity and merge
behaviour is under test.

The candidate rule E-ACTOR-INFRA was declared in docs/research/PHASE9_PLAN.md
before any held-out scenario was evaluated.
"""

from __future__ import annotations

import ast
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd
import pytest

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from packages.research.assembly import invariants as INV  # noqa: E402
from packages.research.assembly.stage1 import attribution as ATTR  # noqa: E402
from packages.research.assembly.stage1 import edges as S1  # noqa: E402

T0 = datetime(2026, 1, 1)
HOUR = timedelta(hours=1)
DAY = timedelta(days=1)


# --------------------------------------------------------------------------
# fixture harness
# --------------------------------------------------------------------------
#: Filler events exist because idf(e) = log(n / df(e)) is ZERO for an entity
#: present in EVERY event, and an edge needs weight > 0. In a 2-event fixture
#: the shared entity is in 100% of events, so production would create no edge at
#: all. The filler raises n without touching the fixture: each one carries a
#: unique host and user far outside the 48h window, so it can never pair with
#: anything. `test_entity_present_in_every_event_creates_no_edge` pins the
#: underlying behaviour explicitly.
N_FILLER = 12


def _filler():
    out = {}
    for i in range(N_FILLER):
        out[f"__fill{i}"] = (T0 + timedelta(days=400 + i), f"filler{i}",
                             {("host", f"FILL{i}")})
    return out


def make(events, *, rule=None, kinds=("host", "process", "file", "extip", "user"),
         filler=True):
    """`events` maps id -> (timestamp, user, {(kind, value), ...})."""
    allev = dict(events)
    if filler:
        allev.update(_filler())
    df = pd.DataFrame([{"event_id": e, "ts_dt": v[0], "user": v[1],
                        "anomaly_score": 0.9, "activity": "logon"}
                       for e, v in allev.items()])
    entities = {e: set(v[2]) for e, v in allev.items()}
    cfg = S1.Stage1Config(kinds=frozenset(kinds), rule=rule)
    g, recs, sup = S1.build_explained_graph(df, entities, cfg)
    keep = set(events)
    g2 = g.subgraph(keep).copy()
    recs = [r for r in recs if r.event_a in keep and r.event_b in keep]
    sup = [r for r in sup if r.event_a in keep and r.event_b in keep]
    return g2, recs, sup


def ev(ts_hours, user, *ents):
    return (T0 + ts_hours * HOUR, user, set(ents))


def H(name):
    return ("host", name)


def U(name):
    return ("user", name)


def X(ip):
    return ("extip", ip)


def F(path):
    return ("file", path)


# --------------------------------------------------------------------------
# A. TAXONOMY (§D)
# --------------------------------------------------------------------------
def test_classify_covers_every_declared_category():
    assert S1.classify(frozenset({U("a")})) == S1.E_USER_ONLY
    assert S1.classify(frozenset({H("h")})) == S1.E_HOST_ONLY
    assert S1.classify(frozenset({X("1.2.3.4")})) == S1.E_NETWORK_ONLY
    assert S1.classify(frozenset({F("f")})) == S1.E_PROCESS_OR_FILE_ONLY
    assert S1.classify(frozenset({H("h"), U("a")})) == S1.E_MULTI


def test_taxonomy_is_deterministic_and_total():
    events = {"a": ev(0, "u1", H("H1")), "b": ev(1, "u1", H("H1")),
              "c": ev(2, "u2", H("H1"), X("9.9.9.9")),
              "d": ev(3, "u2", X("9.9.9.9"))}
    _, r1, _ = make(events)
    _, r2, _ = make(events)
    assert [x.category for x in r1] == [x.category for x in r2]
    assert all(x.category in S1.TAXONOMY for x in r1)
    assert sum(S1.taxonomy_counts(r1).values()) == len(r1)


def test_every_edge_carries_a_reproducible_explanation():
    events = {"a": ev(0, "u1", H("H1")), "b": ev(1, "u1", H("H1"))}
    _, recs, _ = make(events)
    assert len(recs) == 1
    r = recs[0]
    assert r.shared_host == ("H1",)
    assert r.timestamp_gap_hours == 1.0
    assert "shared host=H1" in r.edge_reason
    assert r.graph_relation == "shared_entity_cooccurrence_within_window"
    assert r.actor_a == "u1" and r.actor_b == "u1"


def test_unavailable_is_reported_not_fabricated():
    """An event with no actor must record UNAVAILABLE, never a guess."""
    events = {"a": (T0, None, {H("H1")}), "b": (T0 + HOUR, None, {H("H1")})}
    _, recs, _ = make(events)
    assert recs[0].actor_a == S1.UNAVAILABLE
    assert recs[0].actor_b == S1.UNAVAILABLE
    assert recs[0].shared_user is None


def test_threshold_field_records_that_no_threshold_exists():
    """The audit record must not imply a similarity threshold PRAHARI lacks."""
    events = {"a": ev(0, "u1", H("H1")), "b": ev(1, "u1", H("H1"))}
    _, recs, _ = make(events)
    assert "no similarity threshold" in recs[0].threshold


# --------------------------------------------------------------------------
# B. STAGE-1 SEMANTICS, AS IMPLEMENTED (§I)
# --------------------------------------------------------------------------
def test_similarity_is_OR_based_a_single_shared_entity_suffices():
    events = {"a": ev(0, "u1", H("H1"), F("f1")),
              "b": ev(1, "u2", H("H1"))}          # share host only
    g, _, _ = make(events)
    assert g.has_edge("a", "b")


def test_no_edge_without_a_shared_entity():
    events = {"a": ev(0, "u1", H("H1")), "b": ev(1, "u2", H("H2"))}
    g, _, _ = make(events)
    assert not g.has_edge("a", "b")


def test_window_bounds_the_pairwise_edge():
    inside = {"a": ev(0, "u1", H("H1")), "b": ev(47, "u1", H("H1"))}
    outside = {"a": ev(0, "u1", H("H1")), "b": ev(49, "u1", H("H1"))}
    assert make(inside)[0].has_edge("a", "b")
    assert not make(outside)[0].has_edge("a", "b")


def test_window_boundary_is_inclusive_at_exactly_48h():
    events = {"a": ev(0, "u1", H("H1")), "b": ev(48, "u1", H("H1"))}
    assert make(events)[0].has_edge("a", "b")


def test_inactive_kinds_cannot_create_edges():
    events = {"a": ev(0, "u1", U("u1")), "b": ev(1, "u1", U("u1"))}
    g, _, _ = make(events, kinds=("host",))
    assert not g.has_edge("a", "b")


def test_edge_weight_decays_with_time_but_existence_does_not():
    near = {"a": ev(0, "u1", H("H1")), "b": ev(1, "u1", H("H1"))}
    far = {"a": ev(0, "u1", H("H1")), "b": ev(40, "u1", H("H1"))}
    _, rn, _ = make(near)
    _, rf, _ = make(far)
    assert rn[0].similarity_score > rf[0].similarity_score
    assert make(far)[0].has_edge("a", "b"), "existence is not thresholded"


# --------------------------------------------------------------------------
# C. THE CANDIDATE RULE (§N)
# --------------------------------------------------------------------------
def _two_actors_on_shared_host():
    """Two different actors on a multi-actor server, plus their own endpoints."""
    return {
        "a1": ev(0, "alice", H("SRV"), H("WS-A")),
        "a2": ev(1, "alice", H("WS-A")),
        "b1": ev(2, "bob", H("SRV"), H("WS-B")),
        "b2": ev(3, "bob", H("WS-B")),
    }


def test_candidate_suppresses_cross_actor_shared_host_only_edge():
    events = _two_actors_on_shared_host()
    base, _, _ = make(events)
    cand, _, sup = make(events, rule=S1.ACTOR_INFRA)
    assert base.has_edge("a1", "b1")
    assert not cand.has_edge("a1", "b1")
    assert any("E-ACTOR-INFRA" in (s.suppressed_by or "") for s in sup)


def test_candidate_keeps_same_actor_edges():
    events = _two_actors_on_shared_host()
    cand, _, _ = make(events, rule=S1.ACTOR_INFRA)
    assert cand.has_edge("a1", "a2")
    assert cand.has_edge("b1", "b2")


def test_candidate_keeps_edges_with_any_non_host_evidence():
    events = {"a": ev(0, "alice", H("SRV"), F("shared")),
              "b": ev(1, "bob", H("SRV"), F("shared"))}
    cand, _, _ = make(events, rule=S1.ACTOR_INFRA)
    assert cand.has_edge("a", "b"), "a shared file is real evidence"


def test_candidate_keeps_shared_extip_across_actors():
    events = {"a": ev(0, "alice", X("203.0.113.1")),
              "b": ev(1, "bob", X("203.0.113.1"))}
    cand, _, _ = make(events, rule=S1.ACTOR_INFRA)
    assert cand.has_edge("a", "b"), "a shared C2 address is real evidence"


def test_candidate_keeps_single_actor_host_edges():
    """A personal endpoint is not shared infrastructure."""
    events = {"a": ev(0, "alice", H("WS-A")), "b": ev(1, "alice", H("WS-A"))}
    cand, _, _ = make(events, rule=S1.ACTOR_INFRA)
    assert cand.has_edge("a", "b")


def test_candidate_leaves_unknown_actor_edges_alone():
    events = {"a": (T0, None, {H("SRV")}), "b": (T0 + HOUR, "bob", {H("SRV")}),
              "c": (T0 + 2 * HOUR, "carol", {H("SRV")})}
    cand, _, _ = make(events, rule=S1.ACTOR_INFRA)
    assert cand.has_edge("a", "b"), "unknown actor must not trigger suppression"


def test_candidate_is_zero_parameter():
    """No threshold to tune: the rule is exact set logic."""
    import inspect

    sig = inspect.signature(S1.suppressed_reason)
    assert set(sig.parameters) == {"shared", "actor_a", "actor_b", "fan", "rule"}
    src = inspect.getsource(S1.suppressed_reason)
    assert ">= 2" in src or ">=2" in src or "len(fan.get(h, ())) >= 2" in src


def test_unknown_rule_is_rejected():
    with pytest.raises(ValueError):
        S1.suppressed_reason(frozenset({H("h")}), "a", "b", {}, "E-INVENTED")


def test_rule_none_reproduces_current_behaviour():
    events = _two_actors_on_shared_host()
    a, _, _ = make(events, rule=None)
    b, _, _ = make(events, rule=None)
    assert set(map(frozenset, a.edges())) == set(map(frozenset, b.edges()))


# --------------------------------------------------------------------------
# D. ADVERSARIAL STAGE-1 FIXTURES (§T)
# --------------------------------------------------------------------------
def test_same_host_different_campaigns_is_suppressed():
    events = _two_actors_on_shared_host()
    cand, _, _ = make(events, rule=S1.ACTOR_INFRA)
    assert not cand.has_edge("a1", "b1")


def test_same_user_different_hosts_is_kept():
    events = {"a": ev(0, "alice", U("alice"), H("WS-A")),
              "b": ev(1, "alice", U("alice"), H("WS-B"))}
    cand, _, _ = make(events, rule=S1.ACTOR_INFRA)
    assert cand.has_edge("a", "b")


def test_high_degree_benign_hub_does_not_bind_distinct_actors():
    events = {f"h{i}": ev(i, f"user{i}", H("SRV")) for i in range(8)}
    base, _, _ = make(events)
    cand, _, _ = make(events, rule=S1.ACTOR_INFRA)
    assert base.number_of_edges() == 28          # complete graph on 8 nodes
    assert cand.number_of_edges() == 0


def test_high_degree_hub_with_one_actor_is_preserved():
    events = {f"h{i}": ev(i, "alice", H("SRV")) for i in range(6)}
    cand, _, _ = make(events, rule=S1.ACTOR_INFRA)
    assert cand.number_of_edges() == 15


def test_chain_bridge_across_actors_is_broken():
    events = {"a": ev(0, "alice", H("SRV")),
              "m": ev(1, "mallory", H("SRV")),
              "b": ev(2, "bob", H("SRV"))}
    cand, _, _ = make(events, rule=S1.ACTOR_INFRA)
    assert cand.number_of_edges() == 0


def test_identical_timestamps_are_handled():
    events = {"a": (T0, "alice", {H("SRV")}), "b": (T0, "bob", {H("SRV")})}
    base, _, _ = make(events)
    cand, _, _ = make(events, rule=S1.ACTOR_INFRA)
    assert base.has_edge("a", "b")
    assert not cand.has_edge("a", "b")


def test_isolated_event_has_no_edges():
    events = {"a": ev(0, "alice", H("WS-A")), "lone": ev(1, "zoe", H("WS-Z"))}
    g, _, _ = make(events)
    assert g.degree("lone") == 0


def test_missing_entity_event_is_handled():
    events = {"a": ev(0, "alice", H("WS-A")), "empty": (T0 + HOUR, "alice", set())}
    g, _, _ = make(events)
    assert g.degree("empty") == 0


def test_duplicate_entity_sets_do_not_double_count():
    events = {"a": ev(0, "alice", H("H1")), "b": ev(1, "alice", H("H1"))}
    _, recs, _ = make(events)
    assert recs[0].shared_entity_count == 1


def test_three_campaign_shared_server_fully_disconnects():
    events = {}
    for i, u in enumerate(("alice", "bob", "carol")):
        events[f"{u}1"] = ev(i * 2, u, H("SRV"), H(f"WS-{u}"))
        events[f"{u}2"] = ev(i * 2 + 1, u, H(f"WS-{u}"))
    cand, _, _ = make(events, rule=S1.ACTOR_INFRA)
    import networkx as nx
    comps = list(nx.connected_components(cand))
    assert len(comps) == 3, f"expected one component per actor, got {comps}"


# --------------------------------------------------------------------------
# E. OP3 GUARD (post-hoc extension)
# --------------------------------------------------------------------------
def test_op3_blocks_disjoint_actor_components_sharing_only_a_host():
    fan = {"SRV": {"alice", "bob"}}
    user_of = {"a1": "alice", "a2": "alice", "b1": "bob", "b2": "bob"}
    ok, reason = S1.op3_merge_allowed(("a1", "a2"), ("b1", "b2"),
                                      frozenset({H("SRV")}), user_of, fan)
    assert ok is False
    assert "E-ACTOR-INFRA-OP3" in reason


def test_op3_allows_components_sharing_an_actor():
    fan = {"SRV": {"alice", "bob"}}
    user_of = {"a1": "alice", "b1": "alice"}
    ok, reason = S1.op3_merge_allowed(("a1",), ("b1",), frozenset({H("SRV")}),
                                      user_of, fan)
    assert ok is True and reason is None


def test_op3_allows_when_extip_is_shared():
    fan = {"SRV": {"alice", "bob"}}
    user_of = {"a1": "alice", "b1": "bob"}
    ok, _ = S1.op3_merge_allowed(("a1",), ("b1",),
                                 frozenset({H("SRV"), X("203.0.113.9")}),
                                 user_of, fan)
    assert ok is True


def test_op3_allows_single_actor_host():
    fan = {"WS-A": {"alice"}}
    user_of = {"a1": "alice", "b1": "bob"}
    ok, _ = S1.op3_merge_allowed(("a1",), ("b1",), frozenset({H("WS-A")}),
                                 user_of, fan)
    assert ok is True


def test_op3_allows_when_an_actor_is_unknown():
    fan = {"SRV": {"alice", "bob"}}
    ok, _ = S1.op3_merge_allowed(("a1",), ("b1",), frozenset({H("SRV")}), {}, fan)
    assert ok is True


def test_component_actors_ignores_unknown_users():
    assert S1.component_actors(("a", "b"), {"a": "alice"}) == frozenset({"alice"})


# --------------------------------------------------------------------------
# F. ATTRIBUTION (§E, §F, §G) — analysis only
# --------------------------------------------------------------------------
def _campaign_graph():
    events = _two_actors_on_shared_host()
    g, recs, _ = make(events)
    campaign_of = {"a1": "A", "a2": "A", "b1": "B", "b2": "B"}
    ts = {e: v[0] for e, v in events.items()}
    return g, recs, campaign_of, ts


def test_first_cross_campaign_edge_is_identified_and_explained():
    g, recs, co, ts = _campaign_graph()
    first = ATTR.first_cross_campaign_edge(g, co, ts, recs)
    assert first is not None
    assert {first["event_a"], first["event_b"]} == {"a1", "b1"}
    assert first["shared_kinds"] == ["host"]
    assert first["shared_host"] == ["SRV"]
    assert first["individually_legal"] is True


def test_first_cross_campaign_edge_is_deterministic():
    g, recs, co, ts = _campaign_graph()
    a = ATTR.first_cross_campaign_edge(g, co, ts, recs)
    b = ATTR.first_cross_campaign_edge(g, co, ts, recs)
    assert a == b


def test_no_cross_campaign_edge_returns_none():
    events = {"a": ev(0, "alice", H("WS-A")), "b": ev(1, "alice", H("WS-A"))}
    g, recs, _ = make(events)
    assert ATTR.first_cross_campaign_edge(g, {"a": "A"}, {"a": T0, "b": T0}, recs) is None


def test_edge_cut_finds_the_responsible_edges():
    g, recs, co, _ = _campaign_graph()
    cut = ATTR.edge_cut(g, co, "A", "B")
    assert cut["separable"] and not cut["already_separate"]
    assert cut["n_cut_edges"] == 1
    assert cut["cut_edges"] == [("a1", "b1")]


def test_edge_cut_reports_already_separate_campaigns():
    events = {"a1": ev(0, "alice", H("WS-A")), "a2": ev(1, "alice", H("WS-A")),
              "b1": ev(2, "bob", H("WS-B")), "b2": ev(3, "bob", H("WS-B"))}
    g, _, _ = make(events)
    co = {"a1": "A", "a2": "A", "b1": "B", "b2": "B"}
    assert ATTR.edge_cut(g, co, "A", "B")["already_separate"] is True


def test_edge_cut_never_returns_super_source_links():
    g, recs, co, _ = _campaign_graph()
    cut = ATTR.edge_cut(g, co, "A", "B")
    for a, b in cut["cut_edges"]:
        assert "__A__" not in (a, b) and "__B__" not in (a, b)


def test_describe_cut_names_the_dominant_entity():
    g, recs, co, _ = _campaign_graph()
    cut = ATTR.edge_cut(g, co, "A", "B")
    d = ATTR.describe_cut(cut["cut_edges"], recs)
    assert d["dominant_entity"] == "host:SRV"
    assert d["single_edge_dominates"] is True


def test_hub_analysis_counts_bridging_events():
    g, recs, co, _ = _campaign_graph()
    h = ATTR.hub_analysis(g, co, {}, recs)
    assert h["n_events_bridging_campaigns"] >= 2
    assert h["entities_carrying_cross_campaign_edges"]["host:SRV"] == 1
    assert h["max_degree"] >= 1


def test_campaign_edge_summary_splits_edges_correctly():
    g, recs, co, _ = _campaign_graph()
    s = ATTR.campaign_edge_summary(g, co, recs)
    assert s["cross_campaign_edges"] == 1
    assert s["intra_campaign_edges"] == 2
    assert s["cross_campaign_categories"] == {S1.E_HOST_ONLY: 1}


# --------------------------------------------------------------------------
# G. LABEL LEAKAGE (§O)
# --------------------------------------------------------------------------
def test_edges_module_never_references_a_label_symbol():
    src = (_ROOT / "packages/research/assembly/stage1/edges.py").read_text()
    banned = {"campaign_id", "campaign_of", "ground_truth", "malicious",
              "attack_label", "is_malicious", "y_true"}
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Name) and node.id in banned:
            raise AssertionError(f"label symbol {node.id!r} in production path")
        if isinstance(node, ast.Attribute) and node.attr in banned:
            raise AssertionError(f"label attribute {node.attr!r} in production path")
        if isinstance(node, ast.Constant) and node.value in banned:
            raise AssertionError(f"label key {node.value!r} in production path")


def test_edges_module_does_not_import_the_attribution_module():
    """The assembler must not even be able to reach ground truth."""
    src = (_ROOT / "packages/research/assembly/stage1/edges.py").read_text()
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                assert "attribution" not in a.name
        if isinstance(node, ast.ImportFrom):
            assert "attribution" not in (node.module or "")
            for a in node.names:
                assert "attribution" not in a.name


def test_invariants_module_never_references_a_label_symbol():
    src = (_ROOT / "packages/research/assembly/invariants.py").read_text()
    for bad in ("campaign_id", "campaign_of", "ground_truth", "attack_label"):
        assert bad not in src


def test_graph_is_identical_whether_or_not_labels_exist():
    events = _two_actors_on_shared_host()
    before, _, _ = make(events, rule=S1.ACTOR_INFRA)
    _labels = {"a1": "A", "b1": "B"}       # a caller's labels are not an input
    after, _, _ = make(events, rule=S1.ACTOR_INFRA)
    assert set(map(frozenset, before.edges())) == set(map(frozenset, after.edges()))


# --------------------------------------------------------------------------
# H. PROPERTIES (§U)
# --------------------------------------------------------------------------
def test_stage1_does_not_mutate_its_inputs():
    events = _two_actors_on_shared_host()
    ents_before = {e: set(v[2]) for e, v in events.items()}
    ts_before = {e: v[0] for e, v in events.items()}
    make(events, rule=S1.ACTOR_INFRA)
    assert {e: set(v[2]) for e, v in events.items()} == ents_before
    assert {e: v[0] for e, v in events.items()} == ts_before


def test_stage1_creates_no_events():
    events = _two_actors_on_shared_host()
    g, _, _ = make(events, rule=S1.ACTOR_INFRA)
    assert set(g.nodes()) == set(events)


def test_candidate_only_removes_edges_never_adds():
    events = _two_actors_on_shared_host()
    base, _, _ = make(events)
    cand, _, _ = make(events, rule=S1.ACTOR_INFRA)
    assert set(map(frozenset, cand.edges())) <= set(map(frozenset, base.edges()))


def test_suppressed_plus_kept_equals_baseline_edges():
    events = _two_actors_on_shared_host()
    base, _, _ = make(events)
    cand, kept, sup = make(events, rule=S1.ACTOR_INFRA)
    assert len(kept) + len(sup) == base.number_of_edges()


@pytest.mark.parametrize("seed", [0, 1, 2, 3, 4])
def test_input_order_does_not_change_the_graph(seed):
    import random

    events = _two_actors_on_shared_host()
    keys = list(events)
    random.Random(seed).shuffle(keys)
    shuffled = {k: events[k] for k in keys}
    for rule in (None, S1.ACTOR_INFRA):
        a, _, _ = make(events, rule=rule)
        b, _, _ = make(shuffled, rule=rule)
        assert set(map(frozenset, a.edges())) == set(map(frozenset, b.edges()))


def test_repeated_runs_are_identical():
    events = _two_actors_on_shared_host()
    for rule in (None, S1.ACTOR_INFRA):
        a, ra, _ = make(events, rule=rule)
        b, rb, _ = make(events, rule=rule)
        assert set(map(frozenset, a.edges())) == set(map(frozenset, b.edges()))
        assert [x.to_dict() for x in ra] == [x.to_dict() for x in rb]


def test_actor_fanout_is_computed_from_events_only():
    entities = {"a": {H("SRV")}, "b": {H("SRV")}, "c": {H("WS")}}
    user_of = {"a": "alice", "b": "bob", "c": "carol"}
    fan = S1.actor_fanout(entities, user_of)
    assert fan["SRV"] == {"alice", "bob"}
    assert fan["WS"] == {"carol"}


def test_c1_temporal_invariant_still_holds_with_the_op3_guard():
    """Phase 8's contract must survive the Phase 9 change (§L)."""
    comps = [
        INV.Component(("a1", "a2"), frozenset({H("SRV")}), T0, T0 + DAY),
        INV.Component(("b1", "b2"), frozenset({H("SRV")}), T0 + 20 * DAY,
                      T0 + 21 * DAY),
        INV.Component(("c1", "c2"), frozenset({H("SRV")}), T0 + 40 * DAY,
                      T0 + 41 * DAY),
    ]
    out = INV.agglomerate(comps, timedelta(days=30), INV.MAX_SPAN)
    for c in out:
        assert c.span() <= timedelta(days=30)


def test_op3_guard_can_only_reduce_merging():
    comps = [
        INV.Component(("a1", "a2"), frozenset({H("SRV")}), T0, T0 + DAY),
        INV.Component(("b1", "b2"), frozenset({H("SRV")}), T0 + 2 * DAY,
                      T0 + 3 * DAY),
    ]
    w = timedelta(days=30)
    without = INV.agglomerate(comps, w, INV.MAX_SPAN)
    fan = {"SRV": {"alice", "bob"}}
    user_of = {"a1": "alice", "a2": "alice", "b1": "bob", "b2": "bob"}

    def guard(a, b, shared):
        return S1.op3_merge_allowed(a.events, b.events, shared, user_of, fan)[0]

    with_guard = INV.agglomerate(comps, w, INV.MAX_SPAN, guard)
    assert len(without) == 1
    assert len(with_guard) == 2


def test_op3_guard_default_none_preserves_phase8_behaviour():
    comps = [
        INV.Component(("a1", "a2"), frozenset({H("SRV")}), T0, T0 + DAY),
        INV.Component(("b1", "b2"), frozenset({H("SRV")}), T0 + 2 * DAY,
                      T0 + 3 * DAY),
    ]
    w = timedelta(days=30)
    assert len(INV.agglomerate(comps, w, INV.MAX_SPAN)) == \
           len(INV.agglomerate(comps, w, INV.MAX_SPAN, None))


def test_entity_present_in_every_event_creates_no_edge():
    """idf(e) = log(n/df(e)) = 0 when e is in every event, so weight is 0.

    This is real production behaviour and the reason the fixture harness adds
    filler events: a naive two-event fixture sharing one host would silently
    produce an empty graph.
    """
    events = {"a": ev(0, "alice", H("H1")), "b": ev(1, "alice", H("H1"))}
    g, recs, _ = make(events, filler=False)
    assert g.number_of_edges() == 0
    assert recs == []
    with_filler, recs2, _ = make(events)
    assert with_filler.number_of_edges() == 1
    assert recs2[0].similarity_score > 0
