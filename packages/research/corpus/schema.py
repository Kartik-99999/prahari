#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 12 — the incident-response corpus contract.

WHY A CONTRACT AND NOT AN ADAPTER
---------------------------------
Phase 11 could not validate incident assembly on any external dataset, and the
reason was never "the model underperformed" — it was that the datasets do not
carry the fields assembly consumes. Writing that down as an executable contract
turns an obstacle into a specification: any future corpus either satisfies it or
names precisely which clause it fails.

THE CENTRAL SEPARATION
----------------------
An `IREvent` carries NO label. `campaign_id` and `incident_id` live in a
separate `GroundTruth` object that the production path never receives. This is
structural, not a convention: there is no field on the event to leak.

ACTOR IS NOT ENTITY
-------------------
An actor is a PRINCIPAL — a person or service account that acts. A host, an IP
or a device is an entity that gets acted upon. E-ACTOR-INFRA's whole premise is
"two different PEOPLE sharing infrastructure", so conflating the two would make
the rule meaningless. `actor_value` is non-null ONLY when `actor_status` is
KNOWN, and identity is never inferred from IP, hostname, MAC, process or row
order unless the SOURCE documents that mapping — in which case the mapping is
itself recorded as provenance.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum


class ActorStatus(str, Enum):
    """Frozen in Phase 10; re-declared here as part of the corpus contract."""

    KNOWN = "KNOWN"
    MISSING = "MISSING"
    UNKNOWN = "UNKNOWN"
    CONFLICTING = "CONFLICTING"


#: Values that LOOK like an actor but carry no identity. A collector writing
#: "unknown" into an actor field must never be read as a real person.
PLACEHOLDER_ACTORS = frozenset({"", "-", "unknown", "n/a", "na", "null", "none",
                                "nil", "unset", "undefined", "?"})


class EntityType(str, Enum):
    """Typed entities. No corpus is assumed to support all of them."""

    USER = "USER"
    HOST = "HOST"
    NETWORK = "NETWORK"
    IP = "IP"
    PROCESS = "PROCESS"
    FILE = "FILE"
    PLC = "PLC"
    DEVICE = "DEVICE"
    SERVICE = "SERVICE"
    OTHER = "OTHER"


#: Entity types that denote INFRASTRUCTURE (acted upon) rather than a principal.
INFRASTRUCTURE_TYPES = frozenset({EntityType.HOST, EntityType.NETWORK,
                                  EntityType.IP, EntityType.PLC,
                                  EntityType.DEVICE, EntityType.SERVICE})
#: The only entity type that can carry a principal.
PRINCIPAL_TYPES = frozenset({EntityType.USER})


class SchemaViolation(ValueError):
    """The corpus contract was breached. Never downgraded to a warning."""


def _finite(x: float) -> bool:
    """True only for a real, finite number. NaN and +/-inf are not identities."""
    return x == x and x not in (float("inf"), float("-inf"))


def normalise_actor(value) -> tuple[str, str | None]:
    """Canonical actor normalisation -> (actor_status, actor_value).

    `actor_value` is non-null ONLY for KNOWN. Every other state collapses to
    None so that downstream code cannot accidentally treat a placeholder as an
    identity — which is exactly the fail-open defect Phase 10 found and fixed.
    """
    if value is None:
        return ActorStatus.MISSING.value, None
    if isinstance(value, float) and not _finite(value):          # NaN, +/-inf
        # A numeric error value must never be stringified into an identity:
        # float("inf") would otherwise become an actor literally named "inf",
        # a phantom principal that every actor-keyed rule would then trust.
        return ActorStatus.MISSING.value, None
    text = str(value).strip()
    if not text:
        return ActorStatus.MISSING.value, None
    if text.lower() in PLACEHOLDER_ACTORS:
        return ActorStatus.UNKNOWN.value, None
    return ActorStatus.KNOWN.value, text


def actor_state_of_set(values) -> str:
    """Actor state of a COLLECTION — CONFLICTING when >=2 distinct KNOWN actors."""
    known, states = set(), set()
    for v in values:
        st, val = normalise_actor(v)
        states.add(st)
        if val is not None:
            known.add(val)
    if len(known) >= 2:
        return ActorStatus.CONFLICTING.value
    if len(known) == 1:
        return ActorStatus.KNOWN.value
    if ActorStatus.UNKNOWN.value in states:
        return ActorStatus.UNKNOWN.value
    return ActorStatus.MISSING.value


@dataclass(frozen=True)
class Entity:
    """A typed entity with its own provenance.

    `source` records WHERE the entity came from (which column, which log), so a
    later reader can tell an entity the dataset declared from one a pipeline
    derived.
    """

    entity_id: str
    entity_type: EntityType
    source: str
    provenance: str = ""

    def __post_init__(self):
        if not self.entity_id:
            raise SchemaViolation("entity_id must be non-empty")
        if not isinstance(self.entity_type, EntityType):
            raise SchemaViolation(f"entity_type must be an EntityType, "
                                  f"got {type(self.entity_type).__name__}")
        if not self.source:
            raise SchemaViolation(f"entity {self.entity_id!r} has no source")

    @property
    def is_infrastructure(self) -> bool:
        return self.entity_type in INFRASTRUCTURE_TYPES

    def to_dict(self) -> dict:
        return {"entity_id": self.entity_id, "entity_type": self.entity_type.value,
                "source": self.source, "provenance": self.provenance}


@dataclass(frozen=True)
class IREvent:
    """One incident-response event. CARRIES NO LABEL, BY CONSTRUCTION.

    There is deliberately no `campaign_id`, `incident_id` or `label` field: the
    production path cannot leak what it was never given.
    """

    event_id: str
    timestamp: datetime
    event_type: str
    actor_status: str
    actor_value: str | None = None
    source: str | None = None
    destination: str | None = None
    entities: tuple[Entity, ...] = ()
    event_subtype: str | None = None
    provenance: str = ""

    def __post_init__(self):
        # non-empty AFTER strip: an id of spaces is not an identity, and
        # accepting one lets two distinct events collide on a blank key.
        if not str(self.event_id).strip():
            raise SchemaViolation("event_id must be non-empty after strip")
        if not isinstance(self.timestamp, datetime):
            raise SchemaViolation(
                f"{self.event_id}: timestamp must be a datetime, "
                f"got {type(self.timestamp).__name__} — timestamps are never "
                "manufactured from row order")
        if self.actor_status not in {s.value for s in ActorStatus}:
            raise SchemaViolation(
                f"{self.event_id}: actor_status {self.actor_status!r} invalid")
        known = self.actor_status == ActorStatus.KNOWN.value
        if known and not self.actor_value:
            raise SchemaViolation(
                f"{self.event_id}: actor_status KNOWN requires an actor_value")
        if not known and self.actor_value is not None:
            raise SchemaViolation(
                f"{self.event_id}: actor_value must be None when actor_status is "
                f"{self.actor_status} — a placeholder is not an identity")
        if not self.event_type:
            raise SchemaViolation(f"{self.event_id}: event_type must be non-empty")

    @classmethod
    def build(cls, event_id: str, timestamp: datetime, event_type: str,
              actor=None, **kw) -> "IREvent":
        """Construct with canonical actor normalisation applied."""
        status, value = normalise_actor(actor)
        return cls(event_id=event_id, timestamp=timestamp, event_type=event_type,
                   actor_status=status, actor_value=value, **kw)

    @property
    def infrastructure(self) -> tuple[Entity, ...]:
        return tuple(e for e in self.entities if e.is_infrastructure)

    def to_dict(self) -> dict:
        return {"event_id": self.event_id, "timestamp": self.timestamp.isoformat(),
                "event_type": self.event_type, "event_subtype": self.event_subtype,
                "actor_status": self.actor_status, "actor_value": self.actor_value,
                "source": self.source, "destination": self.destination,
                "entities": [e.to_dict() for e in self.entities],
                "provenance": self.provenance}


class Confidence(str, Enum):
    """Annotation confidence. Levels are never silently mixed."""

    GOLD = "GOLD"        # authoritative: the party that produced the activity
    SILVER = "SILVER"    # strong: independent expert annotation
    BRONZE = "BRONZE"    # weak: derived, heuristic or inferred


@dataclass(frozen=True)
class Campaign:
    """An evaluation-only grouping. Production assembly MUST NOT consume it."""

    campaign_id: str
    campaign_start: datetime
    campaign_end: datetime
    campaign_source: str
    confidence: Confidence
    annotation_method: str

    def __post_init__(self):
        if not self.campaign_id:
            raise SchemaViolation("campaign_id must be non-empty")
        if self.campaign_end < self.campaign_start:
            raise SchemaViolation(
                f"{self.campaign_id}: campaign_end precedes campaign_start")
        if not isinstance(self.confidence, Confidence):
            raise SchemaViolation(f"{self.campaign_id}: confidence must be a "
                                  "Confidence level")
        if not self.campaign_source or not self.annotation_method:
            raise SchemaViolation(
                f"{self.campaign_id}: campaign_source and annotation_method are "
                "required — an unattributed label is not evidence")

    def to_dict(self) -> dict:
        return {"campaign_id": self.campaign_id,
                "campaign_start": self.campaign_start.isoformat(),
                "campaign_end": self.campaign_end.isoformat(),
                "campaign_source": self.campaign_source,
                "confidence": self.confidence.value,
                "annotation_method": self.annotation_method}


@dataclass(frozen=True)
class Incident:
    """An annotated incident. Purity is NOT 100% by construction.

    An incident may legitimately contain benign context: that is what makes
    contamination measurable rather than definitional.
    """

    incident_id: str
    campaign_id: str | None
    event_ids: tuple[str, ...]
    start_time: datetime
    end_time: datetime
    annotation_source: str
    confidence: Confidence

    def __post_init__(self):
        if not self.incident_id:
            raise SchemaViolation("incident_id must be non-empty")
        if not self.event_ids:
            raise SchemaViolation(f"{self.incident_id}: no member events")
        if len(set(self.event_ids)) != len(self.event_ids):
            raise SchemaViolation(f"{self.incident_id}: duplicate event ids")
        if self.end_time < self.start_time:
            raise SchemaViolation(f"{self.incident_id}: end_time precedes start_time")
        if not isinstance(self.confidence, Confidence):
            raise SchemaViolation(f"{self.incident_id}: confidence must be a "
                                  "Confidence level")
        if not self.annotation_source:
            raise SchemaViolation(f"{self.incident_id}: annotation_source required")

    def to_dict(self) -> dict:
        return {"incident_id": self.incident_id, "campaign_id": self.campaign_id,
                "event_ids": list(self.event_ids),
                "start_time": self.start_time.isoformat(),
                "end_time": self.end_time.isoformat(),
                "annotation_source": self.annotation_source,
                "confidence": self.confidence.value}


@dataclass
class GroundTruth:
    """EVALUATION ONLY. Deliberately separate from the event stream.

    `malicious_event_ids` is the per-event label set; campaigns and incidents are
    the groupings assembly is judged against. None of it is reachable from an
    `IREvent`.
    """

    malicious_event_ids: frozenset
    campaigns: tuple[Campaign, ...] = ()
    incidents: tuple[Incident, ...] = ()
    campaign_of: dict = field(default_factory=dict)

    def confidence_levels(self) -> set:
        return ({c.confidence for c in self.campaigns}
                | {i.confidence for i in self.incidents})

    def assert_single_confidence(self) -> None:
        """Mixing GOLD with BRONZE silently would misrepresent the evidence."""
        levels = self.confidence_levels()
        if len(levels) > 1:
            raise SchemaViolation(
                f"mixed annotation confidence levels {sorted(l.value for l in levels)}; "
                "declare them per-stratum instead of averaging over them")

    def to_dict(self) -> dict:
        return {"malicious_event_ids": sorted(self.malicious_event_ids),
                "campaigns": [c.to_dict() for c in self.campaigns],
                "incidents": [i.to_dict() for i in self.incidents],
                "campaign_of": dict(sorted(self.campaign_of.items()))}


#: The declared field contract (TABLE 1).
FIELD_CONTRACT = (
    ("event_id", "str", "required", "corpus", "stable unique event identifier"),
    ("timestamp", "datetime", "required", "corpus",
     "true event time; NEVER derived from row order"),
    ("source", "str|None", "nullable", "corpus", "origin address/host if declared"),
    ("destination", "str|None", "nullable", "corpus", "target address/host if declared"),
    ("entities", "tuple[Entity]", "may be empty", "corpus",
     "typed entities with their own provenance"),
    ("actor_status", "ActorStatus", "required", "derived",
     "KNOWN / MISSING / UNKNOWN / CONFLICTING"),
    ("actor_value", "str|None", "non-null iff KNOWN", "corpus",
     "principal identity; never inferred from IP/host/MAC/process/row order"),
    ("event_type", "str", "required", "corpus", "coarse activity class"),
    ("event_subtype", "str|None", "nullable", "corpus", "finer activity class"),
    ("anomaly_label", "bool", "EVALUATION ONLY", "ground truth",
     "held in GroundTruth.malicious_event_ids, never on the event"),
    ("campaign_id", "str", "EVALUATION ONLY", "ground truth",
     "held in GroundTruth, never on the event"),
    ("incident_id", "str", "EVALUATION ONLY", "ground truth",
     "held in GroundTruth, never on the event"),
)
