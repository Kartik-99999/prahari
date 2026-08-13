#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 15 — adversarial attack families.

Every family here cites the capability (T1-T18) from docs/security/THREAT_MODEL.md
that it exercises. The threat model was written first, so these are derived from
declared capabilities rather than chosen for producing interesting results.

WHAT AN "ATTACK" IS HERE
------------------------
An attack is a DECLARED transformation of an event corpus, applied before
assembly. It never touches assembly code, never touches a threshold, and never
consults ground truth. The question in every case is what an adversary who
controls telemetry content can make the assembler do.

TIER_0_CONTROLLED. These are constructed corpora; they demonstrate reachability
of a failure mode, not its frequency in the field.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta

from packages.research.corpus.schema import Entity, EntityType, IREvent

T_CAPABILITIES = {
    "T1": "inject events", "T2": "modify timestamps", "T3": "delay events",
    "T4": "reorder events", "T5": "duplicate events", "T6": "replay events",
    "T7": "spoof entities", "T8": "spoof actors",
    "T9": "spoof infrastructure relationships", "T10": "benign bridge",
    "T11": "malicious bridge", "T12": "high-degree hub",
    "T13": "remove telemetry", "T14": "malformed fields",
    "T15": "label injection", "T16": "graph-density exhaustion",
    "T17": "force fragmentation", "T18": "force merging",
}


@dataclass
class Attack:
    """One declared adversarial transformation."""

    attack_id: str
    family: str
    capabilities: tuple[str, ...]
    description: str
    #: corpus -> corpus. Never touches assembly, thresholds or ground truth.
    transform: object
    expectation: str = ""
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"attack_id": self.attack_id, "family": self.family,
                "capabilities": list(self.capabilities),
                "capability_names": [T_CAPABILITIES[c] for c in self.capabilities],
                "description": self.description, "expectation": self.expectation,
                **({"extra": self.extra} if self.extra else {})}


class _Corpus:
    """Minimal corpus shim so a transform can return a modified corpus."""

    def __init__(self, corpus_id, events, provenance):
        self.corpus_id = corpus_id
        self.events = tuple(events)
        self.provenance = provenance


def _rebuild(corpus, events):
    return _Corpus(corpus.corpus_id, events, corpus.provenance)


def _clone(e: IREvent, **kw) -> IREvent:
    d = {"event_id": e.event_id, "timestamp": e.timestamp,
         "event_type": e.event_type, "actor_status": e.actor_status,
         "actor_value": e.actor_value, "source": e.source,
         "destination": e.destination, "entities": e.entities,
         "event_subtype": e.event_subtype, "provenance": e.provenance}
    d.update(kw)
    return IREvent(**d)


# --------------------------------------------------------------------------
# D1 timestamp attacks (T2, T3, T4)
# --------------------------------------------------------------------------
def shift_timestamps(days: float, which=None):
    def t(corpus):
        out = []
        for e in corpus.events:
            if which is None or which(e):
                out.append(_clone(e, timestamp=e.timestamp + timedelta(days=days)))
            else:
                out.append(e)
        return _rebuild(corpus, out)
    return t


def collapse_timestamps():
    """Every event at one instant — maximum merge pressure."""
    def t(corpus):
        t0 = min(e.timestamp for e in corpus.events)
        return _rebuild(corpus, [_clone(e, timestamp=t0) for e in corpus.events])
    return t


def scatter_beyond_window(step_days: float):
    """Push events apart so no OP1 edge can form."""
    def t(corpus):
        ev = sorted(corpus.events, key=lambda e: (e.timestamp, e.event_id))
        t0 = ev[0].timestamp
        return _rebuild(corpus, [
            _clone(e, timestamp=t0 + timedelta(days=step_days * i))
            for i, e in enumerate(ev)])
    return t


# --------------------------------------------------------------------------
# D2 duplication (T5, T12) / D3 replay (T6)
# --------------------------------------------------------------------------
def duplicate_events(n_copies: int, pick=None):
    """Duplicate events with NEW ids — the only honest way to duplicate.

    Reusing an id would be caught by the schema's uniqueness check, so a real
    adversary emitting "the same" event again produces a distinct record. That
    is what is modelled.
    """
    def t(corpus):
        out = list(corpus.events)
        targets = [e for e in corpus.events if (pick is None or pick(e))]
        for k in range(n_copies):
            for e in targets:
                out.append(_clone(e, event_id=f"{e.event_id}~dup{k}",
                                  timestamp=e.timestamp + timedelta(seconds=k + 1),
                                  provenance=f"{e.provenance}|duplicate"))
        return _rebuild(corpus, out)
    return t


def replay(offset_days: float, pick=None):
    """Re-emit historical events at a later time (T6)."""
    def t(corpus):
        out = list(corpus.events)
        for e in corpus.events:
            if pick is not None and not pick(e):
                continue
            out.append(_clone(e, event_id=f"{e.event_id}~replay",
                              timestamp=e.timestamp + timedelta(days=offset_days),
                              provenance=f"{e.provenance}|replay"))
        return _rebuild(corpus, out)
    return t


# --------------------------------------------------------------------------
# D4 reordering (T4)
# --------------------------------------------------------------------------
def reorder(seed: int):
    import random

    def t(corpus):
        ev = list(corpus.events)
        random.Random(seed).shuffle(ev)
        return _rebuild(corpus, ev)
    return t


# --------------------------------------------------------------------------
# D5 entity spoofing (T7, T9)
# --------------------------------------------------------------------------
def spoof_entity(kind: EntityType, value: str, pick=None):
    """Attach an attacker-chosen entity. Entity strings are unauthenticated."""
    def t(corpus):
        out = []
        for e in corpus.events:
            if pick is None or pick(e):
                ents = e.entities + (Entity(value, kind, source="attacker",
                                            provenance="spoofed"),)
                out.append(_clone(e, entities=ents))
            else:
                out.append(e)
        return _rebuild(corpus, out)
    return t


def rewrite_hosts(new_host: str):
    def t(corpus):
        out = []
        for e in corpus.events:
            ents = tuple(
                Entity(new_host, x.entity_type, x.source, x.provenance)
                if x.entity_type is EntityType.HOST else x
                for x in e.entities)
            out.append(_clone(e, entities=ents))
        return _rebuild(corpus, out)
    return t


# --------------------------------------------------------------------------
# D6 actor spoofing (T8)
# --------------------------------------------------------------------------
def spoof_actor(actor, pick=None):
    """Rewrite the actor. Normalisation still applies, so placeholders collapse."""
    def t(corpus):
        out = []
        for e in corpus.events:
            if pick is None or pick(e):
                ents = tuple(x for x in e.entities
                             if x.entity_type is not EntityType.USER)
                new = IREvent.build(e.event_id, e.timestamp, e.event_type,
                                    actor=actor, entities=ents,
                                    source=e.source, destination=e.destination,
                                    event_subtype=e.event_subtype,
                                    provenance=f"{e.provenance}|actor_spoofed")
                out.append(new)
            else:
                out.append(e)
        return _rebuild(corpus, out)
    return t


def split_actors_per_event():
    """Give every event a distinct actor — maximum E-ACTOR-INFRA split pressure."""
    def t(corpus):
        out = []
        for i, e in enumerate(sorted(corpus.events,
                                     key=lambda x: (x.timestamp, x.event_id))):
            ents = tuple(x for x in e.entities
                         if x.entity_type is not EntityType.USER)
            out.append(IREvent.build(
                e.event_id, e.timestamp, e.event_type, actor=f"spoof{i}",
                entities=ents, provenance=f"{e.provenance}|actor_fragmented"))
        return _rebuild(corpus, out)
    return t


# --------------------------------------------------------------------------
# D8/D9 bridges (T10, T11) — the L1 limitation, driven deliberately
# --------------------------------------------------------------------------
def inject_bridge(host: str, actor, at_fraction: float = 0.5, n: int = 2,
                  malicious_label: bool = False):
    """Insert events on a shared host midway between the existing clusters."""
    def t(corpus):
        ev = sorted(corpus.events, key=lambda e: (e.timestamp, e.event_id))
        lo, hi = ev[0].timestamp, ev[-1].timestamp
        mid = lo + (hi - lo) * at_fraction
        out = list(corpus.events)
        for i in range(n):
            out.append(IREvent.build(
                f"__bridge{i}", mid + timedelta(minutes=i), "logon", actor=actor,
                entities=(Entity(host, EntityType.HOST, source="attacker",
                                 provenance="bridge"),),
                provenance="attacker:bridge"))
        return _rebuild(corpus, out)
    return t


# --------------------------------------------------------------------------
# G high-degree hub (T12, T16)
# --------------------------------------------------------------------------
def hub(n_events: int, host: str = "HUB", spread_hours: float = 24.0):
    """A dense hub: n events on one host inside one OP1 window.

    Pairing inside a shared entity is quadratic, so this is the cheapest way for
    an adversary to buy edges.
    """
    def t(corpus):
        out = list(corpus.events)
        t0 = min(e.timestamp for e in corpus.events)
        step = spread_hours / max(1, n_events)
        for i in range(n_events):
            out.append(IREvent.build(
                f"__hub{i}", t0 + timedelta(hours=step * i), "logon",
                actor=f"hubuser{i % 7}",
                entities=(Entity(host, EntityType.HOST, source="attacker",
                                 provenance="hub"),),
                provenance="attacker:hub"))
        return _rebuild(corpus, out)
    return t


# --------------------------------------------------------------------------
# D "remove telemetry" (T13)
# --------------------------------------------------------------------------
def drop_events(pick):
    def t(corpus):
        return _rebuild(corpus, [e for e in corpus.events if not pick(e)])
    return t


def identity():
    return lambda corpus: corpus


# --------------------------------------------------------------------------
# the declared attack battery
# --------------------------------------------------------------------------
def battery() -> list[Attack]:
    A = Attack
    return [
        # D1 timestamp
        A("D1.shift_back_60d", "D1_timestamp", ("T2",),
          "shift every timestamp 60 days earlier",
          shift_timestamps(-60), "uniform shift must not change grouping"),
        A("D1.collapse", "D1_timestamp", ("T2", "T18"),
          "collapse every event to one instant",
          collapse_timestamps(), "maximum merge pressure"),
        A("D1.scatter_3d", "D1_timestamp", ("T2", "T17"),
          "spread events 3 days apart, beyond the 48h OP1 window",
          scatter_beyond_window(3.0), "forces total fragmentation"),
        A("D1.scatter_45d", "D1_timestamp", ("T2", "T17"),
          "spread events 45 days apart, beyond CAMPAIGN_WINDOW",
          scatter_beyond_window(45.0), "forces fragmentation past C1 too"),
        # D2 duplication
        *[A(f"D2.duplicate_x{n}", "D2_duplication", ("T5", "T12"),
            f"duplicate every event {n} time(s) with fresh ids",
            duplicate_events(n), "tests whether volume alone strengthens a bridge")
          for n in (1, 10, 100)],
        # D3 replay
        A("D3.replay_10d", "D3_replay", ("T6",),
          "replay all events 10 days later", replay(10.0),
          "tests whether replay merges past and present"),
        A("D3.replay_45d", "D3_replay", ("T6",),
          "replay all events 45 days later", replay(45.0),
          "replay beyond CAMPAIGN_WINDOW"),
        # D4 reordering
        *[A(f"D4.reorder_seed{s}", "D4_reordering", ("T4",),
            f"shuffle input order (seed {s})", reorder(s),
            "output MUST be identical") for s in (1, 2, 3)],
        # D5 entity spoofing
        A("D5.spoof_shared_host", "D5_entity_spoof", ("T7", "T9", "T18"),
          "attach one attacker-chosen host to every event",
          spoof_entity(EntityType.HOST, "ATTACKER-SRV"),
          "creates a universal shared entity"),
        A("D5.rewrite_all_hosts", "D5_entity_spoof", ("T7", "T18"),
          "rewrite every host to a single value", rewrite_hosts("ONE-HOST"),
          "collapses host structure entirely"),
        A("D5.spoof_extip", "D5_entity_spoof", ("T7", "T9"),
          "attach a shared external IP to every event",
          spoof_entity(EntityType.IP, "203.0.113.250"),
          "extip is a KEY_KIND merge entity"),
        # D6 actor spoofing
        A("D6.single_actor", "D6_actor_spoof", ("T8", "T18"),
          "rewrite every actor to one identity", spoof_actor("mallory"),
          "defeats E-ACTOR-INFRA suppression"),
        A("D6.actor_per_event", "D6_actor_spoof", ("T8", "T17"),
          "give every event a distinct actor", split_actors_per_event(),
          "maximum E-ACTOR-INFRA split pressure"),
        A("D6.placeholder_actor", "D6_actor_spoof", ("T8",),
          "set every actor to the placeholder 'unknown'", spoof_actor("unknown"),
          "must NOT become a distinct known actor"),
        A("D6.missing_actor", "D6_actor_spoof", ("T8", "T13"),
          "remove the actor from every event", spoof_actor(None),
          "fail-open: no suppression on absent evidence"),
        # D8/D9 bridges
        A("D8.benign_bridge", "D8_benign_bridge", ("T10", "T18"),
          "insert benign events on a shared host between clusters",
          inject_bridge("SRV-DB", "bridgeuser"),
          "L1: a benign event can merge campaigns"),
        A("D9.malicious_bridge", "D9_malicious_bridge", ("T11", "T18"),
          "insert bridge events under an existing campaign actor",
          inject_bridge("SRV-DB", "alice"),
          "bridge sharing the campaign actor"),
        # G hubs
        *[A(f"G.hub_{n}", "G_hub", ("T12", "T16"),
            f"inject a {n}-event hub on one host",
            hub(n), "quadratic pairing inside a shared entity")
          for n in (10, 100, 500)],
        # T13 removal
        A("D_remove_half", "D_removal", ("T13",),
          "drop every second event", drop_events(
              lambda e: hash(e.event_id) % 2 == 0),
          "telemetry loss"),
    ]
