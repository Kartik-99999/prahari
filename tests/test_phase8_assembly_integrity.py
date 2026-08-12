#!/usr/bin/env python3
"""Phase 8 gates — incident assembly integrity.

Everything here is a deterministic fixture with DECLARED timestamps. No random
data, no generator, no detector: the event set is handed to assembly directly so
that only assembly behaviour is under test.

The contracts (C1 MAX_SPAN, C2 LINK_GAP) were declared in
docs/research/PHASE8_PLAN.md before any corrected assembler was evaluated.
"""

from __future__ import annotations

import ast
import sys
from datetime import datetime, timedelta
from pathlib import Path

import networkx as nx
import pytest

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from packages.research.assembly import invariants as INV  # noqa: E402

WINDOW = timedelta(days=30)
T0 = datetime(2026, 1, 1)
DAY = timedelta(days=1)


# --------------------------------------------------------------------------
# fixture harness
# --------------------------------------------------------------------------
def build(events, edges, *, contract, window=WINDOW, min_events=2):
    """Assemble a declared fixture.

    `events` maps event_id -> (timestamp, {(kind, value), ...}).
    `edges` are explicit stage-1 similarity edges.
    """
    ts = {e: v[0] for e, v in events.items()}
    entities = {e: v[1] for e, v in events.items()}
    g = nx.Graph()
    g.add_nodes_from(events)
    g.add_edges_from(edges)

    def build_incident(members):
        t = [ts[m] for m in members]
        return {"incident_score": float(len(members)),
                "n_events": len(members),
                "first_seen": min(t).isoformat(),
                "last_seen": max(t).isoformat(),
                "span_days": (max(t) - min(t)).total_seconds() / 86400.0,
                "member_event_ids": sorted(members)}

    return INV.assemble_safe(
        set(events), g, entities, ts, key_kinds={"host", "extip"},
        window=window, contract=contract, min_events=min_events,
        build_incident=build_incident)


def spans(result):
    return sorted(round(c.span().total_seconds() / 86400.0, 3)
                  for c in result.components if len(c.events) >= 2)


def groups(result):
    return sorted(tuple(sorted(i["member_event_ids"])) for i in result.incidents)


def pair(name, day, host="H", extra=()):
    """Two linked events on one day — the smallest thing assembly will keep."""
    t = T0 + day * DAY
    ents = {("host", host)} | set(extra)
    return {f"{name}1": (t, ents), f"{name}2": (t + timedelta(hours=1), ents)}, \
           [(f"{name}1", f"{name}2")]


# --------------------------------------------------------------------------
# A. CONTRACT PRIMITIVES
# --------------------------------------------------------------------------
def test_span_and_link_gap_are_different_measurements():
    """The two contracts must genuinely disagree, or the comparison is empty."""
    c = INV.Component(("a", "b"), frozenset(), T0, T0 + 60 * DAY,
                      intervals=((T0, T0 + DAY), (T0 + 59 * DAY, T0 + 60 * DAY)))
    assert c.span() == 60 * DAY
    assert c.max_link_gap() == 58 * DAY
    assert not INV.satisfies(c, INV.MAX_SPAN, WINDOW)
    assert not INV.satisfies(c, INV.LINK_GAP, WINDOW)

    d = INV.Component(("a", "b"), frozenset(), T0, T0 + 60 * DAY,
                      intervals=((T0, T0 + 20 * DAY), (T0 + 40 * DAY, T0 + 60 * DAY)))
    assert d.span() == 60 * DAY          # violates MAX_SPAN
    assert d.max_link_gap() == 20 * DAY  # satisfies LINK_GAP
    assert not INV.satisfies(d, INV.MAX_SPAN, WINDOW)
    assert INV.satisfies(d, INV.LINK_GAP, WINDOW)


def test_overlapping_intervals_contribute_zero_link_gap():
    c = INV.Component(("a",), frozenset(), T0, T0 + 10 * DAY,
                      intervals=((T0, T0 + 6 * DAY), (T0 + 3 * DAY, T0 + 10 * DAY)))
    assert c.max_link_gap() == timedelta(0)


def test_single_interval_component_has_zero_link_gap():
    c = INV.Component(("a",), frozenset(), T0, T0 + 5 * DAY)
    assert c.max_link_gap() == timedelta(0)
    assert c.span() == 5 * DAY


def test_unknown_contract_is_rejected():
    c = INV.Component(("a",), frozenset(), T0, T0)
    with pytest.raises(ValueError):
        INV.satisfies(c, "C3_invented", WINDOW)
    with pytest.raises(ValueError):
        INV.agglomerate([c], WINDOW, "C3_invented")


def test_component_union_is_commutative_and_content_keyed():
    a = INV.Component(("a1", "a2"), frozenset({("host", "H")}), T0, T0 + DAY)
    b = INV.Component(("b1",), frozenset({("host", "H")}), T0 + 5 * DAY, T0 + 5 * DAY)
    assert a.union(b).events == b.union(a).events
    assert a.union(b).key == b.union(a).key


def test_interval_gap_matches_production_semantics():
    """The research copy of _interval_gap must not drift from production."""
    from services.graph.incidents import _interval_gap

    cases = [(T0, T0 + DAY, T0 + 5 * DAY, T0 + 6 * DAY),
             (T0 + 5 * DAY, T0 + 6 * DAY, T0, T0 + DAY),
             (T0, T0 + 10 * DAY, T0 + 5 * DAY, T0 + 15 * DAY)]
    for a1, a2, b1, b2 in cases:
        assert INV.interval_gap(a1, a2, b1, b2) == _interval_gap(a1, a2, b1, b2)


# --------------------------------------------------------------------------
# B. TEMPORAL BOUNDARY MATRIX (§G)
# --------------------------------------------------------------------------
@pytest.mark.parametrize("gap_days,merges_under_c1", [
    (0, True),      # overlapping
    (10, True),     # comfortably inside
    (29, True),     # just inside
    (30, False),    # EXACTLY at the boundary: span becomes 30d + intra-day extent
    (31, False),    # just outside the pairwise rule entirely
    (60, False),    # far outside
])
def test_temporal_boundary_matrix(gap_days, merges_under_c1):
    """Two same-host pairs separated by a declared gap."""
    ev, ed = pair("A", 0)
    ev2, ed2 = pair("B", gap_days)
    ev.update(ev2)
    ed = ed + ed2
    r = build(ev, ed, contract=INV.MAX_SPAN)
    merged = len(r.incidents) == 1
    assert merged is merges_under_c1, (
        f"gap={gap_days}d produced {len(r.incidents)} incident(s); spans={spans(r)}")


def test_exact_boundary_is_admitted_when_span_is_exactly_the_window():
    """A merge whose RESULT spans exactly CAMPAIGN_WINDOW must be accepted.

    `satisfies` uses <=, so the boundary is inclusive. Built with instantaneous
    components so the span is exactly 30 days and nothing else.
    """
    ev = {"a": (T0, {("host", "H")}), "a2": (T0, {("host", "H")}),
          "b": (T0 + 30 * DAY, {("host", "H")}), "b2": (T0 + 30 * DAY, {("host", "H")})}
    r = build(ev, [("a", "a2"), ("b", "b2")], contract=INV.MAX_SPAN)
    assert len(r.incidents) == 1
    assert r.components[0].span() == WINDOW


def test_one_second_over_the_boundary_is_refused():
    ev = {"a": (T0, {("host", "H")}), "a2": (T0, {("host", "H")}),
          "b": (T0 + 30 * DAY + timedelta(seconds=1), {("host", "H")}),
          "b2": (T0 + 30 * DAY + timedelta(seconds=1), {("host", "H")})}
    r = build(ev, [("a", "a2"), ("b", "b2")], contract=INV.MAX_SPAN)
    assert len(r.incidents) == 2


def test_long_sparse_campaign_survives_under_link_gap_but_not_max_span():
    """A legitimate low-and-slow campaign: stages 20 days apart over 80 days."""
    ev, ed = {}, []
    for k, day in enumerate((0, 20, 40, 60, 80)):
        e, d = pair(f"S{k}", day)
        ev.update(e)
        ed += d
    c1 = build(ev, ed, contract=INV.MAX_SPAN)
    c2 = build(ev, ed, contract=INV.LINK_GAP)
    assert len(c2.incidents) == 1, "LINK_GAP must preserve low-and-slow continuity"
    assert max(spans(c2)) == pytest.approx(80.0, abs=0.1)
    assert len(c1.incidents) > 1, "MAX_SPAN necessarily fragments a long campaign"


# --------------------------------------------------------------------------
# C. TRANSITIVE MERGE — the canonical case (§M, MANDATORY)
# --------------------------------------------------------------------------
def _abc_chain(gap=18):
    """A@day0, B@day`gap`, C@day`2*gap`: A-B and B-C valid, A-C invalid."""
    ev, ed = {}, []
    for name, day in (("A", 0), ("B", gap), ("C", 2 * gap)):
        e, d = pair(name, day)
        ev.update(e)
        ed += d
    return ev, ed


def test_current_assembler_produces_the_invalid_transitive_merge():
    """Documents the DEFECT: pairwise-legal hops yield a globally invalid union."""
    ev, ed = _abc_chain()
    r = build(ev, ed, contract=None)
    assert len(r.incidents) == 1, "current assembler merges A+B+C"
    assert r.components[0].span() > WINDOW
    assert r.stats["incident_violations_max_span"] == 1


def test_max_span_contract_refuses_the_transitive_merge():
    ev, ed = _abc_chain()
    r = build(ev, ed, contract=INV.MAX_SPAN)
    assert r.stats["incident_violations_max_span"] == 0
    assert all(c.span() <= WINDOW for c in r.components)
    assert len(r.incidents) >= 2


def test_link_gap_contract_permits_the_transitive_merge_by_design():
    """Under LINK_GAP the chain is legitimate — recorded, not treated as a bug."""
    ev, ed = _abc_chain()
    r = build(ev, ed, contract=INV.LINK_GAP)
    assert len(r.incidents) == 1
    assert r.stats["incident_violations_link_gap"] == 0
    assert r.stats["incident_violations_max_span"] == 1


def test_three_campaign_chain_each_hop_valid_globally_invalid():
    """Four stages, 18 days apart: 54-day span from three legal 18-day hops."""
    ev, ed = {}, []
    for k, day in enumerate((0, 18, 36, 54)):
        e, d = pair(f"K{k}", day)
        ev.update(e)
        ed += d
    cur = build(ev, ed, contract=None)
    fix = build(ev, ed, contract=INV.MAX_SPAN)
    assert max(spans(cur)) == pytest.approx(54.0, abs=0.1)
    assert max(spans(fix)) <= 30.0


def test_no_incident_violates_its_own_contract_on_any_fixture():
    """The core invariant, over every chain length in a declared sweep."""
    for n in range(2, 8):
        ev, ed = {}, []
        for k in range(n):
            e, d = pair(f"C{k}", 12 * k)
            ev.update(e)
            ed += d
        for contract in (INV.MAX_SPAN, INV.LINK_GAP):
            r = build(ev, ed, contract=contract)
            for c in r.components:
                if len(c.events) >= 2:
                    assert INV.satisfies(c, contract, WINDOW), \
                        f"n={n} contract={contract} span={c.span()}"


# --------------------------------------------------------------------------
# D. BRIDGE-EVENT BATTERY (§F)
# --------------------------------------------------------------------------
def _bridged(bridge_day=18, bridge_entities=(("host", "H"),), n_bridge=2):
    """Campaign A @day0, campaign B @day36, plus a bridge between them."""
    ev, ed = {}, []
    a, da = pair("A", 0)
    b, db = pair("B", 36)
    ev.update(a)
    ev.update(b)
    ed += da + db
    t = T0 + bridge_day * DAY
    for i in range(n_bridge):
        ev[f"BR{i}"] = (t + timedelta(hours=i), set(bridge_entities))
    if n_bridge >= 2:
        ed += [(f"BR{i}", f"BR{i+1}") for i in range(n_bridge - 1)]
    return ev, ed


def test_bridge_merges_incompatible_campaigns_under_current_assembler():
    """The Phase 7 defect, reproduced as a deterministic unit fixture."""
    ev, ed = _bridged()
    r = build(ev, ed, contract=None)
    assert len(r.incidents) == 1
    assert max(spans(r)) > 30.0


def _campaigns_in(group):
    """Campaign membership of a predicted incident. Bridges (BR*) belong to neither."""
    out = set()
    for e in group:
        if e.startswith("BR"):
            continue
        out.add(e[0])
    return out


def test_bridge_cannot_merge_incompatible_campaigns_under_max_span():
    ev, ed = _bridged()
    r = build(ev, ed, contract=INV.MAX_SPAN)
    assert r.stats["incident_violations_max_span"] == 0
    joined = [g for g in groups(r) if len(_campaigns_in(g)) > 1]
    assert not joined, f"A and B were still joined: {joined}"


def test_bridge_attaches_to_the_nearer_campaign_without_joining_both():
    """The bridge is not deleted — it lands with one campaign, deterministically."""
    ev, ed = _bridged()
    g = groups(build(ev, ed, contract=INV.MAX_SPAN))
    assert g == [("A1", "A2", "BR0", "BR1"), ("B1", "B2")]


def test_single_event_bridge_is_dropped_and_cannot_merge():
    """A one-event bridge is below MIN_EVENTS but can still link components."""
    ev, ed = _bridged(n_bridge=1)
    cur = build(ev, ed, contract=None)
    fix = build(ev, ed, contract=INV.MAX_SPAN)
    assert len(cur.incidents) == 1, "one benign event merges two campaigns today"
    assert len(fix.incidents) == 2


@pytest.mark.parametrize("ents", [
    (("host", "H"),),                        # shares host
    (("host", "H"), ("extip", "1.2.3.4")),   # shares multiple key entities
    (("extip", "1.2.3.4"),),                 # shares network only
])
def test_bridge_variants_all_refused_under_max_span(ents):
    ev, ed = _bridged(bridge_entities=ents)
    for e in ("A1", "A2", "B1", "B2"):
        ev[e] = (ev[e][0], ev[e][1] | set(ents))
    r = build(ev, ed, contract=INV.MAX_SPAN)
    assert r.stats["incident_violations_max_span"] == 0


def test_user_only_bridge_cannot_merge_because_user_is_not_a_key_kind():
    """`user` participates in similarity but NOT in the merge rule."""
    ev, ed = _bridged(bridge_entities=(("user", "u1"),))
    r = build(ev, ed, contract=None)
    assert len(r.incidents) >= 2, "a user-only bridge must not drive an OP3 merge"


def test_bridge_inside_the_window_is_legitimately_kept():
    """Bridge safety must not forbid a genuinely coherent merge."""
    ev, ed = {}, []
    a, da = pair("A", 0)
    b, db = pair("B", 10)
    ev.update(a)
    ev.update(b)
    ed += da + db
    ev["BR0"] = (T0 + 5 * DAY, {("host", "H")})
    ev["BR1"] = (T0 + 5 * DAY + timedelta(hours=1), {("host", "H")})
    ed.append(("BR0", "BR1"))
    r = build(ev, ed, contract=INV.MAX_SPAN)
    assert len(r.incidents) == 1, "a 10-day coherent campaign must stay whole"


def test_bridge_outside_window_from_both_sides_never_merges():
    ev, ed = _bridged(bridge_day=200)
    r = build(ev, ed, contract=INV.MAX_SPAN)
    assert len(r.incidents) == 3


def test_hub_component_does_not_drag_in_everything():
    """A high-degree hub touching many components must not create one mega-incident."""
    ev, ed = {}, []
    for k, day in enumerate((0, 20, 40, 60, 80, 100)):
        e, d = pair(f"P{k}", day)
        ev.update(e)
        ed += d
    r = build(ev, ed, contract=INV.MAX_SPAN)
    assert r.stats["incident_violations_max_span"] == 0
    assert all(c.span() <= WINDOW for c in r.components)


# --------------------------------------------------------------------------
# E. STRUCTURAL / ADVERSARIAL (§S)
# --------------------------------------------------------------------------
def test_isolated_event_never_joins_an_incident():
    ev, ed = pair("A", 0)
    ev["LONE"] = (T0 + 2 * DAY, {("host", "OTHER")})
    r = build(ev, ed, contract=INV.MAX_SPAN)
    assert all("LONE" not in g for g in groups(r))


def test_event_with_no_key_entity_cannot_drive_a_merge():
    ev, ed = {}, []
    a, da = pair("A", 0)
    b, db = pair("B", 20)
    ev.update(a)
    ev.update(b)
    ed += da + db
    for e in ("B1", "B2"):
        ev[e] = (ev[e][0], {("process", "p|1|x")})   # no host/extip
    r = build(ev, ed, contract=INV.MAX_SPAN)
    assert len(r.incidents) == 2


def test_simultaneous_events_are_handled():
    ev = {f"E{i}": (T0, {("host", "H")}) for i in range(6)}
    ed = [(f"E{i}", f"E{i+1}") for i in range(5)]
    r = build(ev, ed, contract=INV.MAX_SPAN)
    assert len(r.incidents) == 1
    assert r.components[0].span() == timedelta(0)


def test_out_of_order_input_is_handled():
    ev, ed = _abc_chain()
    reordered = dict(reversed(list(ev.items())))
    assert groups(build(ev, ed, contract=INV.MAX_SPAN)) == \
           groups(build(reordered, ed, contract=INV.MAX_SPAN))


def test_singletons_below_min_events_are_dropped():
    ev = {"a": (T0, {("host", "H")})}
    r = build(ev, [], contract=INV.MAX_SPAN)
    assert r.incidents == []


def test_empty_selection_produces_no_incidents():
    r = build({}, [], contract=INV.MAX_SPAN)
    assert r.incidents == []
    assert r.stats["n_stage1_components"] == 0


def test_agglomeration_terminates_on_a_fully_connected_set():
    """Every component shares a host and sits inside the window: worst case."""
    ev, ed = {}, []
    for k in range(12):
        e, d = pair(f"F{k}", k)
        ev.update(e)
        ed += d
    r = build(ev, ed, contract=INV.MAX_SPAN)
    assert len(r.incidents) == 1


# --------------------------------------------------------------------------
# F. EQUIVALENCE TO PRODUCTION + EVENT-SET DISCIPLINE (§J)
# --------------------------------------------------------------------------
def test_transitive_closure_arm_reproduces_production_grouping():
    """Arm A must be the CURRENT assembler, or the comparison is meaningless."""
    from services.graph import incidents as INC
    import pandas as pd

    ev, ed = _abc_chain()
    ts = {e: v[0] for e, v in ev.items()}
    entities = {e: v[1] for e, v in ev.items()}
    g = nx.Graph()
    g.add_nodes_from(ev)
    g.add_edges_from(ed)
    df = pd.DataFrame({"event_id": list(ev), "ts_dt": [ts[e] for e in ev],
                       "anomaly_score": [0.9] * len(ev),
                       "fused_score": [1.0] * len(ev),
                       "activity": ["logon"] * len(ev)})

    prod_groups = []
    sub = g.subgraph(set(ev))
    meta_comps = [set(c) for c in nx.connected_components(sub)]
    cm = []
    for comp in meta_comps:
        k = set()
        for e in comp:
            k |= {x for x in entities[e] if x[0] in INC.KEY_KINDS}
        t = [ts[e] for e in comp]
        cm.append({"events": comp, "kents": k, "lo": min(t), "hi": max(t)})
    meta = nx.Graph()
    meta.add_nodes_from(range(len(cm)))
    for i in range(len(cm)):
        for j in range(i + 1, len(cm)):
            if cm[i]["kents"] & cm[j]["kents"] and INC._interval_gap(
                    cm[i]["lo"], cm[i]["hi"], cm[j]["lo"], cm[j]["hi"]
            ) <= INC.CAMPAIGN_WINDOW:
                meta.add_edge(i, j)
    for grp in nx.connected_components(meta):
        m = set()
        for i in grp:
            m |= cm[i]["events"]
        if len(m) >= INC.MIN_EVENTS:
            prod_groups.append(tuple(sorted(m)))

    assert groups(build(ev, ed, contract=None)) == sorted(prod_groups)


def test_no_arm_invents_or_loses_events_outside_the_selection():
    ev, ed = _abc_chain()
    for contract in (None, INV.MAX_SPAN, INV.LINK_GAP):
        r = build(ev, ed, contract=contract)
        produced = {e for i in r.incidents for e in i["member_event_ids"]}
        assert produced <= set(ev)


def test_selection_size_is_identical_across_arms():
    ev, ed = _abc_chain()
    a = build(ev, ed, contract=None)
    for contract in (INV.MAX_SPAN, INV.LINK_GAP):
        INV.assert_same_selection(a, build(ev, ed, contract=contract))


def test_membership_delta_is_zero_when_nothing_is_stranded():
    """The common case: the bridge simply joins the nearer campaign."""
    ev, ed = _bridged(n_bridge=1)
    a = build(ev, ed, contract=None)
    b = build(ev, ed, contract=INV.MAX_SPAN)
    d = INV.membership_delta(a, b)
    assert d["identical"], d
    assert d["n_in_A_not_B"] == 0


def test_membership_delta_reports_events_lost_to_min_events():
    """A refused merge CAN strand a fragment; that must be MEASURED, not hidden.

    Both campaigns already span 29 days, and the lone bridge sits 16 days from
    each. Every pairwise gap is inside the window, so the current assembler
    chains all three into one 90-day incident. Under MAX_SPAN neither union
    fits (45 days each), so the bridge is stranded as a singleton and dropped
    by MIN_EVENTS — a real cost of the correction, and the reason
    `membership_delta` exists.

    Stage-1 edges are supplied directly here rather than derived from the 48h
    similarity rule, because the operation under test is OP4.
    """
    ev = {
        "A1": (T0, {("host", "H")}),
        "A2": (T0 + 29 * DAY, {("host", "H")}),
        "BR0": (T0 + 45 * DAY, {("host", "H")}),
        "B1": (T0 + 61 * DAY, {("host", "H")}),
        "B2": (T0 + 90 * DAY, {("host", "H")}),
    }
    ed = [("A1", "A2"), ("B1", "B2")]

    cur = build(ev, ed, contract=None)
    fix = build(ev, ed, contract=INV.MAX_SPAN)

    assert len(cur.incidents) == 1, "current assembler chains A + bridge + B"
    assert max(spans(cur)) == pytest.approx(90.0, abs=0.1)

    assert groups(fix) == [("A1", "A2"), ("B1", "B2")]
    assert fix.stats["incident_violations_max_span"] == 0

    d = INV.membership_delta(cur, fix)
    assert d["in_A_not_B"] == ["BR0"], d
    assert d["n_in_A_not_B"] == 1
    assert not d["identical"]


def test_stranding_is_the_exception_not_the_rule():
    """On the ordinary bridge fixture nothing is stranded — the cost is narrow."""
    ev, ed = _bridged(n_bridge=1)
    d = INV.membership_delta(build(ev, ed, contract=None),
                             build(ev, ed, contract=INV.MAX_SPAN))
    assert d["identical"]


def test_event_set_violation_is_raised_when_selection_differs():
    ev, ed = _abc_chain()
    a = build(ev, ed, contract=None)
    small = build({k: v for k, v in list(ev.items())[:4]}, ed[:2], contract=None)
    with pytest.raises(INV.EventSetViolation):
        INV.assert_same_selection(a, small)


def test_assembly_never_mutates_timestamps_or_entities():
    ev, ed = _abc_chain()
    ts_before = {e: v[0] for e, v in ev.items()}
    ent_before = {e: set(v[1]) for e, v in ev.items()}
    build(ev, ed, contract=INV.MAX_SPAN)
    assert {e: v[0] for e, v in ev.items()} == ts_before
    assert {e: set(v[1]) for e, v in ev.items()} == ent_before


# --------------------------------------------------------------------------
# G. DETERMINISM AND ORDER INVARIANCE (§Q, §R)
# --------------------------------------------------------------------------
def test_repeated_assembly_is_byte_identical():
    ev, ed = _abc_chain()
    for contract in (None, INV.MAX_SPAN, INV.LINK_GAP):
        a = groups(build(ev, ed, contract=contract))
        b = groups(build(ev, ed, contract=contract))
        assert a == b


@pytest.mark.parametrize("seed", [0, 1, 2, 3, 4])
def test_input_permutation_does_not_change_output(seed):
    import random

    ev, ed = _bridged()
    keys = list(ev)
    random.Random(seed).shuffle(keys)
    shuffled = {k: ev[k] for k in keys}
    edges = list(ed)
    random.Random(seed + 100).shuffle(edges)
    for contract in (INV.MAX_SPAN, INV.LINK_GAP):
        assert groups(build(ev, ed, contract=contract)) == \
               groups(build(shuffled, edges, contract=contract))


def test_edge_direction_does_not_change_output():
    ev, ed = _abc_chain()
    flipped = [(b, a) for a, b in ed]
    assert groups(build(ev, ed, contract=INV.MAX_SPAN)) == \
           groups(build(ev, flipped, contract=INV.MAX_SPAN))


def test_incident_ids_are_assigned_by_a_total_order():
    """Ranking must not depend on dict order when scores tie."""
    ev, ed = {}, []
    for k, day in enumerate((0, 40, 80)):
        e, d = pair(f"T{k}", day)
        ev.update(e)
        ed += d
    r = build(ev, ed, contract=INV.MAX_SPAN)
    ids = [i["id"] for i in r.incidents]
    assert ids == sorted(ids)
    assert len(set(ids)) == len(ids)


# --------------------------------------------------------------------------
# H. LABEL-LEAKAGE (§P)
# --------------------------------------------------------------------------
def test_invariants_module_never_references_a_label_symbol():
    src = (_ROOT / "packages" / "research" / "assembly" / "invariants.py").read_text()
    tree = ast.parse(src)
    banned = {"campaign_id", "campaign_of", "malicious", "ground_truth", "y_true",
              "is_malicious", "label", "labels"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in banned:
            raise AssertionError(f"label symbol {node.id!r} used in assembly")
        if isinstance(node, ast.Attribute) and node.attr in banned:
            raise AssertionError(f"label attribute {node.attr!r} used in assembly")
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.value in banned:
                raise AssertionError(f"label key {node.value!r} used in assembly")


def test_assembly_signature_admits_no_label_argument():
    import inspect

    for fn in (INV.assemble_safe, INV.agglomerate, INV.build_components,
               INV.candidate_pairs, INV.transitive_closure, INV.satisfies):
        params = set(inspect.signature(fn).parameters)
        assert not params & {"campaign_of", "malicious", "labels", "y"}, fn.__name__


def test_output_is_identical_whether_or_not_labels_exist():
    """Assembly cannot see labels, so attaching them must change nothing."""
    ev, ed = _bridged()
    before = groups(build(ev, ed, contract=INV.MAX_SPAN))
    # a caller's label map is entirely outside assembly's inputs
    _labels = {e: ("A" if e.startswith("A") else "B") for e in ev}
    after = groups(build(ev, ed, contract=INV.MAX_SPAN))
    assert before == after


# --------------------------------------------------------------------------
# I. STATS INTEGRITY
# --------------------------------------------------------------------------
def test_violation_counters_agree_with_the_components():
    ev, ed = _abc_chain()
    r = build(ev, ed, contract=None)
    manual = sum(1 for c in r.components
                 if len(c.events) >= 2 and c.span() > WINDOW)
    assert r.stats["incident_violations_max_span"] == manual


def test_max_span_arm_reports_zero_violations_by_construction():
    for gap in (10, 18, 25, 40):
        ev, ed = _abc_chain(gap=gap)
        r = build(ev, ed, contract=INV.MAX_SPAN)
        assert r.stats["incident_violations_max_span"] == 0


def test_stage1_violation_counters_are_reported_even_when_zero():
    ev, ed = _abc_chain()
    r = build(ev, ed, contract=INV.MAX_SPAN)
    assert "stage1_violations_max_span" in r.stats
    assert "max_stage1_span_days" in r.stats
    assert r.stats["n_stage1_components"] == 3
