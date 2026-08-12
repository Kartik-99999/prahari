#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 12 — TIER 0 synthetic incident-response corpus.

THIS IS NOT EXTERNAL VALIDATION AND CANNOT BECOME IT.
-----------------------------------------------------
Every corpus produced here carries `Tier.TIER_0_SYNTHETIC`, and
`provenance.assert_not_overclaimed` raises if any result derived from it is
described as external validation, independent validation, generalization or
operational validation. The tier travels WITH the data rather than depending on
whoever writes the summary.

WHAT IT IS FOR
--------------
Proving that the Phase 12 contract is SATISFIABLE, and giving Phases 8-10's
assembly invariants a corpus of declared edge cases to be tested against:
property tests, adversarial cases, regression. It says nothing whatever about
whether PRAHARÍ generalizes.

DESIGN
------
Every scenario is a declared specification — actors, hosts, times, campaign
membership — rendered deterministically. No randomness, no seeds, no drift.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from packages.research.corpus.provenance import (
    AnnotationSource,
    CorpusProvenance,
    LicenceStatus,
    Tier,
)
from packages.research.corpus.schema import (
    Campaign,
    Confidence,
    Entity,
    EntityType,
    GroundTruth,
    Incident,
    IREvent,
)
from packages.research.corpus.validation import Corpus, canonicalise

T0 = datetime(2026, 1, 1)
HOUR = timedelta(hours=1)
DAY = timedelta(days=1)


@dataclass(frozen=True)
class EventSpec:
    """One declared event. `campaign` is EVALUATION-ONLY and never reaches IREvent."""

    offset_hours: float
    actor: object                      # str | None; placeholders allowed on purpose
    hosts: tuple[str, ...] = ()
    campaign: str | None = None        # None => benign
    event_type: str = "logon"
    extip: str | None = None


@dataclass(frozen=True)
class ScenarioSpec:
    """A declared synthetic scenario. The specification IS the documentation."""

    scenario_id: str
    description: str
    tests: str                         # which assembly property it exercises
    events: tuple[EventSpec, ...]
    expected_campaigns: int
    notes: str = ""
    _extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"scenario_id": self.scenario_id, "description": self.description,
                "tests": self.tests, "n_events": len(self.events),
                "expected_campaigns": self.expected_campaigns, "notes": self.notes,
                "events": [{"offset_hours": e.offset_hours, "actor": e.actor,
                            "hosts": list(e.hosts), "campaign": e.campaign,
                            "event_type": e.event_type, "extip": e.extip}
                           for e in self.events]}


def _ev(spec: ScenarioSpec, i: int, e: EventSpec) -> IREvent:
    ents = [Entity(h, EntityType.HOST, source="synthetic:hosts",
                   provenance=spec.scenario_id) for h in e.hosts]
    if e.extip:
        ents.append(Entity(e.extip, EntityType.IP, source="synthetic:extip",
                           provenance=spec.scenario_id))
    st, val = __import__(
        "packages.research.corpus.schema", fromlist=["normalise_actor"]
    ).normalise_actor(e.actor)
    if val:
        ents.append(Entity(val, EntityType.USER, source="synthetic:actor",
                           provenance=spec.scenario_id))
    return IREvent.build(
        event_id=f"{spec.scenario_id}-E{i:03d}",
        timestamp=T0 + timedelta(hours=e.offset_hours),
        event_type=e.event_type, actor=e.actor,
        entities=tuple(ents), provenance=f"synthetic:{spec.scenario_id}")


def render(spec: ScenarioSpec) -> tuple[Corpus, GroundTruth]:
    """Render a declared specification into a corpus + separate ground truth."""
    events = tuple(_ev(spec, i, e) for i, e in enumerate(spec.events))
    prov = CorpusProvenance(
        corpus_id=spec.scenario_id, tier=Tier.TIER_0_SYNTHETIC,
        source="PRAHARÍ SENTINEL Phase 12 synthetic generator",
        licence=LicenceStatus.OPEN,
        acquisition="deterministically generated from a declared ScenarioSpec",
        acquired_at=T0, notes=spec.description)
    corpus = Corpus(spec.scenario_id, canonicalise(events), prov)

    mal, campaign_of = set(), {}
    per_campaign: dict[str, list] = {}
    for i, e in enumerate(spec.events):
        if e.campaign is None:
            continue
        eid = f"{spec.scenario_id}-E{i:03d}"
        mal.add(eid)
        campaign_of[eid] = e.campaign
        per_campaign.setdefault(e.campaign, []).append(
            (T0 + timedelta(hours=e.offset_hours), eid))

    campaigns, incidents = [], []
    for cid, rows in sorted(per_campaign.items()):
        times = sorted(t for t, _ in rows)
        campaigns.append(Campaign(
            campaign_id=cid, campaign_start=times[0], campaign_end=times[-1],
            campaign_source=AnnotationSource.SYNTHETIC_GENERATOR.value,
            confidence=Confidence.GOLD,
            annotation_method="declared in the generating ScenarioSpec"))
        incidents.append(Incident(
            incident_id=f"{spec.scenario_id}-INC-{cid}", campaign_id=cid,
            event_ids=tuple(sorted(e for _t, e in rows)),
            start_time=times[0], end_time=times[-1],
            annotation_source=AnnotationSource.SYNTHETIC_GENERATOR.value,
            confidence=Confidence.GOLD))

    gt = GroundTruth(frozenset(mal), tuple(campaigns), tuple(incidents), campaign_of)
    return corpus, gt


# --------------------------------------------------------------------------
# the declared scenario inventory (§N) — 25 cases
# --------------------------------------------------------------------------
def _pair(off, actor, host, campaign=None, **kw):
    return (EventSpec(off, actor, (host,), campaign, **kw),
            EventSpec(off + 1, actor, (host,), campaign, **kw))


def _scenarios() -> tuple[ScenarioSpec, ...]:
    S = []

    S.append(ScenarioSpec(
        "S01_single_campaign", "One campaign, one actor, one host",
        "baseline: assembly must recover a single campaign intact",
        _pair(0, "alice", "WS-A", "A") + _pair(4, "alice", "WS-A", "A"), 1))

    S.append(ScenarioSpec(
        "S02_two_campaigns_disjoint", "Two campaigns, disjoint actors and hosts",
        "campaign separation with no shared surface at all",
        _pair(0, "alice", "WS-A", "A") + _pair(6, "bob", "WS-B", "B"), 2))

    S.append(ScenarioSpec(
        "S03_three_campaigns", "Three campaigns, disjoint actors",
        "multi-campaign separation beyond two",
        _pair(0, "alice", "WS-A", "A") + _pair(6, "bob", "WS-B", "B")
        + _pair(12, "carol", "WS-C", "C"), 3))

    S.append(ScenarioSpec(
        "S04_overlapping_campaigns", "Two campaigns overlapping in time",
        "temporal overlap must not by itself force a merge",
        _pair(0, "alice", "WS-A", "A") + _pair(0, "bob", "WS-B", "B"), 2))

    S.append(ScenarioSpec(
        "S05_shared_host_disjoint_actors",
        "Two campaigns sharing a server, different actors",
        "the MC3 defect: E-ACTOR-INFRA must prevent the infrastructure merge",
        _pair(0, "alice", "SRV", "A") + _pair(3, "bob", "SRV", "B"), 2,
        notes="SRV is multi-actor; actors are disjoint"))

    S.append(ScenarioSpec(
        "S06_shared_user_distinct_hosts",
        "One actor operating on two hosts",
        "a shared principal IS campaign evidence and must not be suppressed",
        _pair(0, "alice", "WS-A", "A") + _pair(3, "alice", "WS-B", "A"), 1))

    S.append(ScenarioSpec(
        "S07_shared_network", "Two campaigns sharing an external IP",
        "shared C2 infrastructure is real evidence, unlike a shared server",
        (EventSpec(0, "alice", ("WS-A",), "A", extip="203.0.113.9"),
         EventSpec(1, "alice", ("WS-A",), "A", extip="203.0.113.9"),
         EventSpec(3, "bob", ("WS-B",), "B", extip="203.0.113.9"),
         EventSpec(4, "bob", ("WS-B",), "B", extip="203.0.113.9")), 2))

    S.append(ScenarioSpec(
        "S08_benign_bridge", "A benign event linking two campaigns",
        "a false positive must not merge campaigns (Phase 7/8 defect)",
        _pair(0, "alice", "SRV", "A") + (EventSpec(24, "mallory", ("SRV",), None),)
        + _pair(48, "bob", "SRV", "B"), 2))

    S.append(ScenarioSpec(
        "S09_malicious_bridge", "A malicious event of campaign A near campaign B",
        "a genuine campaign event may legitimately extend its own campaign",
        _pair(0, "alice", "SRV", "A") + (EventSpec(24, "alice", ("SRV",), "A"),)
        + _pair(48, "bob", "SRV", "B"), 2))

    S.append(ScenarioSpec(
        "S10_long_campaign", "One campaign spanning 80 days",
        "C1 MAX_SPAN vs a legitimately long campaign",
        tuple(EventSpec(i * 24 * 20, "alice", ("WS-A",), "A") for i in range(5)), 1,
        notes="stages 20 days apart; total span 80 days exceeds CAMPAIGN_WINDOW"))

    S.append(ScenarioSpec(
        "S11_short_campaign", "One campaign inside a single hour",
        "minimum viable campaign",
        (EventSpec(0, "alice", ("WS-A",), "A"),
         EventSpec(0.25, "alice", ("WS-A",), "A"),
         EventSpec(0.5, "alice", ("WS-A",), "A")), 1))

    S.append(ScenarioSpec(
        "S12_campaign_gap", "One campaign with a 40-day quiet period",
        "MAX_SPAN vs LINK_GAP semantics (the Phase 8 contract choice)",
        _pair(0, "alice", "WS-A", "A") + _pair(40 * 24, "alice", "WS-A", "A"), 1))

    S.append(ScenarioSpec(
        "S13_simultaneous_campaigns", "Two campaigns at identical timestamps",
        "zero temporal separation with distinct actors",
        (EventSpec(0, "alice", ("SRV",), "A"), EventSpec(0, "bob", ("SRV",), "B"),
         EventSpec(1, "alice", ("SRV",), "A"), EventSpec(1, "bob", ("SRV",), "B")), 2))

    S.append(ScenarioSpec(
        "S14_actor_missing", "Campaign events with no actor recorded",
        "MISSING actor must never satisfy 'distinct actor' (fail-open)",
        _pair(0, None, "SRV", "A") + _pair(3, "bob", "SRV", "B"), 2))

    S.append(ScenarioSpec(
        "S15_actor_unknown_placeholder", "Actor recorded as the string 'unknown'",
        "a placeholder must not be read as a real principal (Phase 10 defect)",
        _pair(0, "unknown", "SRV", "A") + _pair(3, "bob", "SRV", "B"), 2))

    S.append(ScenarioSpec(
        "S16_actor_conflict", "One campaign whose events carry two actors",
        "CONFLICTING actor state within a single campaign",
        (EventSpec(0, "alice", ("SRV",), "A"), EventSpec(1, "bob", ("SRV",), "A"),
         EventSpec(2, "alice", ("SRV",), "A")), 1))

    S.append(ScenarioSpec(
        "S17_high_degree_hub", "Eight actors on one shared server",
        "a benign high-degree hub must not bind everything into one incident",
        tuple(EventSpec(i, f"user{i}", ("SRV",), None) for i in range(8))
        + _pair(20, "alice", "WS-A", "A"), 1))

    S.append(ScenarioSpec(
        "S18_transitive_chain", "A@day0, B@day18, C@day36 on one host",
        "the Phase 8 transitive defect: pairwise-legal hops, globally invalid",
        _pair(0, "alice", "SRV", "A") + _pair(18 * 24, "alice", "SRV", "A")
        + _pair(36 * 24, "alice", "SRV", "A"), 1))

    S.append(ScenarioSpec(
        "S19_stage1_bridge", "Campaigns joined by a shared host within 48h",
        "a stage-1 (OP1) similarity bridge",
        _pair(0, "alice", "SRV", "A") + _pair(3, "bob", "SRV", "B"), 2))

    S.append(ScenarioSpec(
        "S20_stage2_bridge", "Campaigns joined only at the meta-merge",
        "a stage-2 (OP3) bridge outside the 48h similarity window",
        _pair(0, "alice", "SRV", "A") + _pair(10 * 24, "bob", "SRV", "B"), 2))

    S.append(ScenarioSpec(
        "S21_both_stage_bridges", "Campaigns bridged at BOTH stages",
        "OP1 and OP3 bridges together (Phase 9 finding)",
        _pair(0, "alice", "SRV", "A") + _pair(3, "bob", "SRV", "B")
        + _pair(10 * 24, "bob", "SRV", "B"), 2))

    S.append(ScenarioSpec(
        "S22_isolated_malicious_event", "A single malicious event with no neighbours",
        "MIN_EVENTS drops it; campaign recall must reflect that honestly",
        (EventSpec(0, "alice", ("WS-A",), "A"),
         EventSpec(200, "bob", ("WS-Z",), None),
         EventSpec(201, "bob", ("WS-Z",), None)), 1))

    S.append(ScenarioSpec(
        "S23_benign_only_component", "A cluster containing no malicious events",
        "a false incident: W8 must count it",
        _pair(0, "alice", "WS-A", "A")
        + (EventSpec(5, "dave", ("WS-D",), None),
           EventSpec(6, "dave", ("WS-D",), None)), 1))

    S.append(ScenarioSpec(
        "S24_shared_host_and_user", "Two campaigns sharing BOTH actor and host",
        "entity-identical campaigns: NOT separable by any label-free rule (MC2)",
        _pair(0, "alice", "SRV", "A") + _pair(3, "alice", "SRV", "B"), 2,
        notes="documents an inherent limit, not a fixable defect"))

    S.append(ScenarioSpec(
        "S25_multi_campaign_shared_infra", "Three campaigns, one shared server",
        "three-way infrastructure sharing with disjoint actors",
        _pair(0, "alice", "SRV", "A") + _pair(6, "bob", "SRV", "B")
        + _pair(12, "carol", "SRV", "C"), 3))

    return tuple(S)


SCENARIOS = {s.scenario_id: s for s in _scenarios()}


def build_all() -> dict:
    """Render every declared scenario. Deterministic; no seeds involved."""
    return {sid: render(spec) for sid, spec in SCENARIOS.items()}
