#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 8 — incident-contract invariants and a safe assembler.

RESEARCH CANDIDATE. `services/graph/incidents.py` is NOT modified by this phase.

WHAT IS WRONG WITH THE CURRENT ASSEMBLER
----------------------------------------
`assemble()` guards time on its two PAIRWISE operations and on neither of its two
TRANSITIVE ones:

    OP1 similarity edge      shared entity AND |dt| <= 48h        BOUNDED
    OP2 connected_components transitive closure over OP1          UNBOUNDED
    OP3 meta merge           shared host/extip AND gap <= 30d     BOUNDED
    OP4 connected_components transitive closure over OP3          UNBOUNDED

Measured on MC1: every pairwise OP3 merge is legal (max gap 28 days), yet the
incident that results spans 69 days across 12 components whose endpoints are 66
days apart and were never directly merged. The pairwise check is satisfied at
every step and the global property is still violated, which is the defining
shape of a transitive-closure defect.

THE CORRECTION
--------------
Validate the RESULT of a merge, not its two boundary components. `agglomerate`
replaces OP4 with a deterministic greedy agglomeration that accepts a merge only
when the resulting union satisfies a declared contract. Everything else — event
eligibility, the similarity graph, stage-1 components, the OP3 pair rule, the
minimum size and the scoring formula — is untouched, so the two arms always see
an identical event set.

WHY TWO CONTRACTS AND NOT ONE
-----------------------------
Whether the 69-day incident is a BUG depends entirely on what CAMPAIGN_WINDOW is
supposed to mean, and the codebase says both things:

  * the docstring ("a low-and-slow chain whose stages are >48h apart is
    reassembled") reads as a PERMISSION TO MERGE ACROSS A QUIET PERIOD, i.e. a
    bound on the gap between consecutive stages — under which a 69-day incident
    with no gap over 28 days is CORRECT;
  * the constant's name and inline comment ("merge components within this
    temporal span") read as a BOUND ON INCIDENT DURATION — under which it is a
    violation.

Picking one first would decide the experiment in advance. Both are implemented,
both are evaluated, and the report states which the evidence supports.

DETERMINISM
-----------
Replacing a connected-component closure with greedy agglomeration invites order
dependence, so every ordering key here is derived from CONTENT (sorted member
event ids, interval timestamps) and never from input order or dict iteration
order. `test_phase8_assembly_integrity.py` asserts permutation invariance.

NO LABELS
---------
Nothing in this module reads a campaign id, a ground-truth set, or any label.
Merge decisions see timestamps, entities and event ids only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

import networkx as nx

# --------------------------------------------------------------------------
# contracts
# --------------------------------------------------------------------------
#: Declared in docs/research/PHASE8_PLAN.md BEFORE any corrected assembler ran.
MAX_SPAN = "C1_max_span"
LINK_GAP = "C2_link_gap"
CONTRACTS = (MAX_SPAN, LINK_GAP)


class ContractViolation(RuntimeError):
    """Raised when an assembled incident breaches its declared contract."""


class EventSetViolation(RuntimeError):
    """Raised when an assembly arm changed the event set it was given."""


@dataclass(frozen=True)
class Component:
    """A stage-1 similarity component, annotated exactly as `assemble` does it.

    `events` is a sorted tuple so the component has a canonical, content-derived
    identity that does not depend on the order events arrived in.
    """

    events: tuple[str, ...]
    key_entities: frozenset
    lo: datetime
    hi: datetime
    intervals: tuple[tuple[datetime, datetime], ...] = ()

    def __post_init__(self):
        if not self.intervals:
            object.__setattr__(self, "intervals", ((self.lo, self.hi),))

    @property
    def key(self) -> tuple:
        """Canonical ordering key: content only, never input order."""
        return (self.lo, self.hi, self.events)

    def union(self, other: "Component") -> "Component":
        return Component(
            events=tuple(sorted(set(self.events) | set(other.events))),
            key_entities=self.key_entities | other.key_entities,
            lo=min(self.lo, other.lo),
            hi=max(self.hi, other.hi),
            intervals=tuple(sorted(self.intervals + other.intervals)),
        )

    def span(self) -> timedelta:
        return self.hi - self.lo

    def max_link_gap(self) -> timedelta:
        """Largest quiet period between temporally consecutive member intervals.

        Overlapping intervals contribute a zero gap. This is the quantity a
        "low-and-slow campaign continues after a quiet period" reading of
        CAMPAIGN_WINDOW is actually about.
        """
        merged: list[list[datetime]] = []
        for lo, hi in sorted(self.intervals):
            if merged and lo <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], hi)
            else:
                merged.append([lo, hi])
        gaps = [merged[i + 1][0] - merged[i][1] for i in range(len(merged) - 1)]
        return max(gaps) if gaps else timedelta(0)


def satisfies(component: Component, contract: str, window: timedelta) -> bool:
    """Does a candidate merged component satisfy the declared contract?"""
    if contract == MAX_SPAN:
        return component.span() <= window
    if contract == LINK_GAP:
        return component.max_link_gap() <= window
    raise ValueError(f"unknown contract {contract!r}")


def violations(component: Component, window: timedelta) -> dict:
    """Both contract measurements for one component. Reported, never thresholded."""
    return {
        "n_events": len(component.events),
        "span_days": round(component.span().total_seconds() / 86400.0, 4),
        "max_link_gap_days": round(
            component.max_link_gap().total_seconds() / 86400.0, 4),
        "violates_max_span": component.span() > window,
        "violates_link_gap": component.max_link_gap() > window,
    }


# --------------------------------------------------------------------------
# stage-1 components (identical to the current assembler)
# --------------------------------------------------------------------------
def build_components(selected: set[str], sim_graph: nx.Graph, entities: dict,
                     ts: dict, key_kinds: set[str]) -> list[Component]:
    """OP2 — connected components of the similarity graph over selected events.

    Reproduced verbatim from `assemble` so the two arms diverge at OP4 and
    nowhere else.
    """
    out = []
    for comp in nx.connected_components(sim_graph.subgraph(selected)):
        comp = set(comp)
        kents: set = set()
        for eid in comp:
            kents |= {e for e in entities[eid] if e[0] in key_kinds}
        times = [ts[e] for e in comp]
        out.append(Component(events=tuple(sorted(comp)),
                             key_entities=frozenset(kents),
                             lo=min(times), hi=max(times)))
    return sorted(out, key=lambda c: c.key)


def interval_gap(a_lo, a_hi, b_lo, b_hi) -> timedelta:
    """Gap between two [start,end] intervals (zero if they overlap).

    Same semantics as `services.graph.incidents._interval_gap`; duplicated so
    the research candidate does not depend on a private production symbol.
    """
    if a_hi < b_lo:
        return b_lo - a_hi
    if b_hi < a_lo:
        return a_lo - b_hi
    return timedelta(0)


def candidate_pairs(components: list[Component], window: timedelta,
                    op3_guard=None) -> list[tuple]:
    """OP3 — shared key entity within window, plus an OPTIONAL extra guard.

    `op3_guard(a, b, shared)` may veto a pair. It defaults to None, which
    reproduces the production rule exactly.
    """
    pairs = []
    for i in range(len(components)):
        for j in range(i + 1, len(components)):
            a, b = components[i], components[j]
            shared = a.key_entities & b.key_entities
            if not shared:
                continue
            gap = interval_gap(a.lo, a.hi, b.lo, b.hi)
            if gap > window:
                continue
            if op3_guard is not None and not op3_guard(a, b, shared):
                continue
            pairs.append((gap, i, j))
    return pairs


# --------------------------------------------------------------------------
# OP4 — the correction
# --------------------------------------------------------------------------
def transitive_closure(components: list[Component], window: timedelta,
                       op3_guard=None) -> list[Component]:
    """CURRENT behaviour: connected components over the OP3 pair graph.

    Provided here so the two arms can be compared inside one harness. It is a
    faithful reimplementation of the production OP4, and a test asserts it
    reproduces `services.graph.incidents.assemble`'s grouping exactly.
    """
    g = nx.Graph()
    g.add_nodes_from(range(len(components)))
    for _gap, i, j in candidate_pairs(components, window, op3_guard):
        g.add_edge(i, j)
    out = []
    for group in nx.connected_components(g):
        merged = components[min(group)]
        for idx in sorted(group):
            if idx != min(group):
                merged = merged.union(components[idx])
        out.append(merged)
    return sorted(out, key=lambda c: c.key)


def agglomerate(components: list[Component], window: timedelta,
                contract: str, op3_guard=None) -> list[Component]:
    """CORRECTED OP4 — accept a merge only if the RESULT satisfies the contract.

    Greedy, closest-pair-first, run to a fixed point. Ordering is by
    (gap, canonical component key), both content-derived, so the output is
    invariant to input order.

    Closest-first matters: it means a merge is attempted between the components
    that are most plausibly one campaign before any long-range link is tried, so
    the contract refuses the *marginal* link rather than an arbitrary one.
    """
    if contract not in CONTRACTS:
        raise ValueError(f"unknown contract {contract!r}")
    current = sorted(components, key=lambda c: c.key)

    while True:
        pairs = candidate_pairs(current, window, op3_guard)
        if not pairs:
            break
        # deterministic: nearest first, then canonical content order
        pairs.sort(key=lambda p: (p[0], current[p[1]].key, current[p[2]].key))
        merged_any = False
        for _gap, i, j in pairs:
            cand = current[i].union(current[j])
            if not satisfies(cand, contract, window):
                continue
            rest = [c for k, c in enumerate(current) if k not in (i, j)]
            current = sorted(rest + [cand], key=lambda c: c.key)
            merged_any = True
            break          # re-evaluate pairs against the new component set
        if not merged_any:
            break
    return current


# --------------------------------------------------------------------------
# the assembler under test
# --------------------------------------------------------------------------
@dataclass
class AssemblyResult:
    components: list[Component]
    incidents: list[dict]
    contract: str
    window: timedelta
    stats: dict = field(default_factory=dict)


def assemble_safe(selected: set[str], sim_graph: nx.Graph, entities: dict,
                  ts: dict, *, key_kinds: set[str], window: timedelta,
                  contract: str | None, min_events: int,
                  build_incident, op3_guard=None) -> AssemblyResult:
    """Full assembly with OP4 swapped for the declared contract.

    `contract=None` reproduces CURRENT behaviour (unbounded transitive closure).
    `build_incident` is the production incident builder, passed in rather than
    reimplemented, so incident scoring is provably identical across arms.
    """
    comps = build_components(selected, sim_graph, entities, ts, key_kinds)
    stage1 = [violations(c, window) for c in comps]

    if contract is None:
        groups = transitive_closure(comps, window, op3_guard)
    else:
        groups = agglomerate(comps, window, contract, op3_guard)

    incidents = []
    for g in groups:
        if len(g.events) < min_events:
            continue
        incidents.append(build_incident(set(g.events)))
    incidents.sort(key=lambda x: (-x["incident_score"], x["member_event_ids"][0]))
    for rank, inc in enumerate(incidents, 1):
        inc["id"] = f"INC-{rank:03d}"

    produced = {e for i in incidents for e in i["member_event_ids"]}
    if not produced <= set(selected):
        raise EventSetViolation(
            f"assembly emitted {len(produced - set(selected))} event(s) outside "
            "the selected set")

    kept = [g for g in groups if len(g.events) >= min_events]
    return AssemblyResult(
        components=groups, incidents=incidents,
        contract=contract or "CURRENT_transitive_closure", window=window,
        stats={
            "selected_events": len(selected),
            "n_stage1_components": len(comps),
            "n_groups": len(groups),
            "n_incidents": len(incidents),
            "stage1_violations_max_span": sum(
                1 for v in stage1 if v["violates_max_span"]),
            "stage1_violations_link_gap": sum(
                1 for v in stage1 if v["violates_link_gap"]),
            "max_stage1_span_days": max(
                (v["span_days"] for v in stage1), default=0.0),
            "incident_violations_max_span": sum(
                1 for g in kept if g.span() > window),
            "incident_violations_link_gap": sum(
                1 for g in kept if g.max_link_gap() > window),
            "max_incident_span_days": round(max(
                (g.span().total_seconds() / 86400.0 for g in kept), default=0.0), 4),
            "max_incident_link_gap_days": round(max(
                (g.max_link_gap().total_seconds() / 86400.0 for g in kept),
                default=0.0), 4),
        })


def assert_same_selection(a: AssemblyResult, b: AssemblyResult) -> None:
    """The INPUT event set must be identical across arms.

    This is the §J guarantee that matters: no arm may create, delete or re-score
    an event. It is checked on `selected_events`, which both arms are handed,
    rather than on incident membership — see `membership_delta` for why those
    two are not the same thing.
    """
    if a.stats["selected_events"] != b.stats["selected_events"]:
        raise EventSetViolation(
            f"selected event sets differ: {a.stats['selected_events']} vs "
            f"{b.stats['selected_events']}")


def membership_delta(a: AssemblyResult, b: AssemblyResult) -> dict:
    """Events that appear in incidents under one arm but not the other.

    A refused merge can leave a fragment below MIN_EVENTS, which assembly then
    drops. That is a REAL consequence of the correction, not a bookkeeping
    error, so it is measured and reported rather than asserted away: an
    invariant-safe assembler that silently loses malicious events by
    fragmenting them into singletons would be a bad trade, and this is the
    number that reveals it.
    """
    ea = {e for i in a.incidents for e in i["member_event_ids"]}
    eb = {e for i in b.incidents for e in i["member_event_ids"]}
    return {
        "in_A_not_B": sorted(ea - eb),
        "in_B_not_A": sorted(eb - ea),
        "n_in_A_not_B": len(ea - eb),
        "n_in_B_not_A": len(eb - ea),
        "identical": ea == eb,
    }
