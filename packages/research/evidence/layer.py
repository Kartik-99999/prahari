#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 16 — the evidence-retention layer (M1, M2, M3).

THE ARCHITECTURAL RULE
----------------------
This layer is STRICTLY ADDITIVE. It observes what assembly produced and records
what assembly discarded. It never returns anything to assembly, never mutates an
event, and never creates or alters an incident.

    events ──▶ incident assembly ──▶ INCIDENTS      (frozen, untouched)
       │
       └─────▶ evidence retention ──▶ ORPHAN / EVIDENCE / RELATION records

That separation is the whole design. SEC-01 is a VISIBILITY failure — the
evidence is correct, it simply stops existing in the output — so the fix belongs
in a visibility layer, not in the merge rules. Widening a window or lowering
MIN_EVENTS would restore recall by making incidents looser, trading a visibility
failure for a correctness failure.

NO LABELS
---------
Every function here takes a corpus and an assembly run. None takes ground truth.
Evaluation code computes retention afterwards; the layer itself cannot see a
label, and a test asserts the module never names one.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

#: M2 bounds, declared in the pre-registration BEFORE evaluation.
MAX_RECORDS = 10_000
MAX_AGE_DAYS = 90

ORPHAN = "ORPHAN_OBSERVATION"
EVIDENCE = "EVIDENCE_RECORD"
RELATION = "EVIDENCE_RELATION"

#: Confidence is a fixed label, not a score. A number here would invite someone
#: to threshold on it and quietly turn evidence back into detection.
LOW_CONFIDENCE = "LOW_CONFIDENCE"


class EvidenceViolation(RuntimeError):
    """The evidence layer did something only assembly is allowed to do."""


@dataclass(frozen=True)
class OrphanObservation:
    """A component assembly discarded for being below MIN_EVENTS.

    It is deliberately NOT an incident: it has no incident id, no score, no
    campaign, and no members beyond the events it observed.
    """

    record_type: str
    event_ids: tuple[str, ...]
    first_seen: datetime
    last_seen: datetime
    entities: tuple[str, ...]
    actor_status: str
    actor_values: tuple[str, ...]
    reason: str
    confidence: str
    provenance: str

    def to_dict(self) -> dict:
        return {"record_type": self.record_type,
                "event_ids": list(self.event_ids),
                "first_seen": self.first_seen.isoformat(),
                "last_seen": self.last_seen.isoformat(),
                "entities": list(self.entities),
                "actor_status": self.actor_status,
                "actor_values": list(self.actor_values),
                "reason": self.reason, "confidence": self.confidence,
                "provenance": self.provenance}


@dataclass(frozen=True)
class EvidenceRelation:
    """A weak observed relationship. NOT incident membership.

    `record_type` is RELATION and there is no incident field at all, so nothing
    downstream can mistake it for a merge.
    """

    record_type: str
    event_a: str
    event_b: str
    shared_entities: tuple[str, ...]
    gap_hours: float
    beyond_op1: bool
    beyond_campaign_window: bool
    provenance: str

    def to_dict(self) -> dict:
        return {"record_type": self.record_type, "event_a": self.event_a,
                "event_b": self.event_b,
                "shared_entities": list(self.shared_entities),
                "gap_hours": self.gap_hours, "beyond_op1": self.beyond_op1,
                "beyond_campaign_window": self.beyond_campaign_window,
                "provenance": self.provenance}


def _actor_state(values) -> str:
    from packages.research.corpus.schema import actor_state_of_set

    return actor_state_of_set(values)


# --------------------------------------------------------------------------
# M1 — low-confidence orphan observations
# --------------------------------------------------------------------------
def orphan_observations(corpus, run, min_events: int = 2) -> list[OrphanObservation]:
    """Every component assembly dropped, retained as an observation (M1).

    Derived from `run["op4_components"]` — the exact objects assembly discarded —
    so the record cannot drift from what actually happened.
    """
    ts = run["inputs"].ts
    ents = run["inputs"].entities
    actors = run["inputs"].user_of
    out = []
    for comp in run["op4_components"]:
        if len(comp.events) >= min_events:
            continue
        ev = tuple(sorted(comp.events))
        times = [ts[e] for e in ev]
        vals = tuple(sorted({a for a in (actors.get(e) for e in ev) if a}))
        out.append(OrphanObservation(
            record_type=ORPHAN, event_ids=ev,
            first_seen=min(times), last_seen=max(times),
            entities=tuple(sorted({f"{k}:{v}" for e in ev for k, v in ents[e]})),
            actor_status=_actor_state([actors.get(e) for e in ev]),
            actor_values=vals,
            reason=(f"component of {len(ev)} event(s) is below MIN_EVENTS="
                    f"{min_events}; retained as evidence, NOT as an incident"),
            confidence=LOW_CONFIDENCE,
            provenance=f"corpus={corpus.corpus_id};arm={run['arm']}"))
    return sorted(out, key=lambda o: (o.first_seen, o.event_ids))


# --------------------------------------------------------------------------
# M2 — bounded temporal-proximity evidence queue
# --------------------------------------------------------------------------
@dataclass
class EvidenceQueue:
    """A bounded, deterministic evidence store (M2).

    Eviction is oldest-first by (timestamp, event_ids), never by insertion
    order — so two runs that ingest the same records in different orders evict
    identically. Duplicate ingestion is idempotent by content key, which is what
    stops an adversary inflating the store by re-emitting events.
    """

    max_records: int = MAX_RECORDS
    max_age_days: int = MAX_AGE_DAYS
    records: list = field(default_factory=list)
    evicted: int = 0
    rejected_duplicates: int = 0

    def _key(self, rec) -> tuple:
        return (rec.first_seen, rec.event_ids)

    def ingest(self, records, now: datetime | None = None) -> "EvidenceQueue":
        seen = {self._key(r) for r in self.records}
        for r in records:
            k = self._key(r)
            if k in seen:
                self.rejected_duplicates += 1
                continue
            seen.add(k)
            self.records.append(r)
        self._prune(now)
        return self

    def _prune(self, now: datetime | None) -> None:
        if now is not None:
            cutoff = now - timedelta(days=self.max_age_days)
            keep = [r for r in self.records if r.last_seen >= cutoff]
            self.evicted += len(self.records) - len(keep)
            self.records = keep
        self.records.sort(key=self._key)
        if len(self.records) > self.max_records:
            drop = len(self.records) - self.max_records
            self.records = self.records[drop:]           # oldest-first eviction
            self.evicted += drop

    @property
    def size(self) -> int:
        return len(self.records)

    def event_ids(self) -> set:
        return {e for r in self.records for e in r.event_ids}

    def to_dict(self) -> dict:
        return {"max_records": self.max_records, "max_age_days": self.max_age_days,
                "size": self.size, "evicted": self.evicted,
                "rejected_duplicates": self.rejected_duplicates,
                "bounded": self.size <= self.max_records}


# --------------------------------------------------------------------------
# M3 — evidence relations, outside the incident graph
# --------------------------------------------------------------------------
def evidence_relations(corpus, run, op1_hours: float = 48.0,
                       campaign_window_days: int = 30,
                       max_relations: int = MAX_RECORDS) -> list[EvidenceRelation]:
    """Shared-entity relations at ANY temporal distance (M3).

    These record that two events touched the same entity, and how far apart.
    They are explicitly NOT merges: nothing consumes them, and the record has no
    incident field to be mistaken for one.

    `max_relations` bounds the output because relations are quadratic in events
    sharing an entity — the same density surface Phase 15 measured as SEC-04.
    """
    ts = run["inputs"].ts
    ents = run["inputs"].entities
    by_entity: dict = {}
    for eid, es in ents.items():
        for e in es:
            by_entity.setdefault(e, []).append(eid)

    out, seen = [], set()
    for entity, members in sorted(by_entity.items()):
        members = sorted(members, key=lambda e: (ts[e], e))
        for i in range(len(members)):
            for j in range(i + 1, len(members)):
                a, b = members[i], members[j]
                key = (a, b)
                if key in seen:
                    continue
                gap = abs((ts[b] - ts[a]).total_seconds()) / 3600.0
                if gap <= op1_hours:
                    continue        # already an OP1 edge; not new evidence
                seen.add(key)
                shared = tuple(sorted(f"{k}:{v}" for k, v in (ents[a] & ents[b])))
                out.append(EvidenceRelation(
                    record_type=RELATION, event_a=a, event_b=b,
                    shared_entities=shared, gap_hours=round(gap, 4),
                    beyond_op1=True,
                    beyond_campaign_window=gap > campaign_window_days * 24,
                    provenance=f"corpus={corpus.corpus_id};arm={run['arm']}"))
                if len(out) >= max_relations:
                    return sorted(out, key=lambda r: (r.event_a, r.event_b))
    return sorted(out, key=lambda r: (r.event_a, r.event_b))


# --------------------------------------------------------------------------
# applying a mitigation
# --------------------------------------------------------------------------
@dataclass
class Retention:
    """What a mitigation retained. Incidents are carried through UNCHANGED."""

    mitigation: str
    incidents: list
    orphans: list = field(default_factory=list)
    queue: EvidenceQueue | None = None
    relations: list = field(default_factory=list)

    def retained_event_ids(self) -> set:
        """Events visible ANYWHERE in the output — incident or evidence."""
        out = {e for i in self.incidents for e in i["member_event_ids"]}
        out |= {e for o in self.orphans for e in o.event_ids}
        if self.queue is not None:
            out |= self.queue.event_ids()
        out |= {r.event_a for r in self.relations}
        out |= {r.event_b for r in self.relations}
        return out

    def evidence_record_count(self) -> int:
        return (len(self.orphans) + len(self.relations)
                + (self.queue.size if self.queue else 0))

    def to_dict(self) -> dict:
        return {"mitigation": self.mitigation,
                "n_incidents": len(self.incidents),
                "n_orphans": len(self.orphans),
                "n_relations": len(self.relations),
                "queue": self.queue.to_dict() if self.queue else None,
                "n_evidence_records": self.evidence_record_count()}


MITIGATIONS = ("M0", "M1", "M2", "M3")


def apply_mitigation(corpus, run, mitigation: str, min_events: int = 2,
                     now: datetime | None = None) -> Retention:
    """Run one mitigation over an assembly result. Incidents pass through as-is."""
    if mitigation not in MITIGATIONS:
        raise ValueError(f"unknown mitigation {mitigation!r}")
    incidents = [dict(i) for i in run["incidents"]]          # defensive copy
    if mitigation == "M0":
        return Retention("M0", incidents)
    if mitigation == "M1":
        return Retention("M1", incidents,
                         orphans=orphan_observations(corpus, run, min_events))
    if mitigation == "M2":
        orphans = orphan_observations(corpus, run, min_events)
        q = EvidenceQueue().ingest(orphans, now=now)
        return Retention("M2", incidents, orphans=[], queue=q)
    return Retention("M3", incidents,
                     orphans=orphan_observations(corpus, run, min_events),
                     relations=evidence_relations(corpus, run))


def assert_incidents_unchanged(base_run, retention: Retention) -> None:
    """R12 — a mitigation may not change incident semantics at all."""
    base = [sorted(i["member_event_ids"]) for i in base_run["incidents"]]
    got = [sorted(i["member_event_ids"]) for i in retention.incidents]
    if base != got:
        raise EvidenceViolation(
            f"{retention.mitigation} altered incident membership: "
            f"{len(base)} -> {len(got)} incidents")
