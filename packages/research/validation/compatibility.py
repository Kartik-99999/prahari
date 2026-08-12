#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 11 — what can each external dataset actually validate?

This module exists because Phase 11's central result is a NEGATIVE one about the
corpus rather than about PRAHARÍ, and a negative result of that kind is only
credible if it is derived mechanically from the data rather than asserted.

WHAT ASSEMBLY REQUIRES
----------------------
PRAHARÍ's incident assembly is not a scorer; it is a structural pipeline:

    OP1 similarity edge   needs TIMESTAMPS and SHARED ENTITIES
    OP2 components        needs OP1
    OP3 meta merge        needs KEY_KIND entities (host / extip) and TIMESTAMPS
    C1  MAX_SPAN          needs TIMESTAMPS
    E-ACTOR-INFRA         needs ACTOR identity
    campaign metrics      need CAMPAIGN IDs (not per-event attack labels)

A dataset missing any of these cannot exercise the corresponding claim, and no
amount of preprocessing can supply it without inventing data. So each capability
is gated on the FIELDS THE DATASET ACTUALLY DECLARES, and the reason is carried
alongside the verdict.

STATUS VALUES
-------------
    SUPPORTED           every required field is present
    PARTIALLY_SUPPORTED some present; the claim can be partially exercised
    UNAVAILABLE         a required field does not exist in the dataset
    UNSAFE_TO_APPLY     fields exist but their semantics do not carry the
                        meaning the rule assumes
"""

from __future__ import annotations

from dataclasses import dataclass

from packages.datasets.contract import FieldRole

SUPPORTED = "SUPPORTED"
PARTIAL = "PARTIALLY_SUPPORTED"
UNAVAILABLE = "UNAVAILABLE"
UNSAFE = "UNSAFE_TO_APPLY"

#: Capability -> the field roles it cannot run without.
REQUIREMENTS = {
    "event_detection": (FieldRole.EVENT_ID, FieldRole.LABEL),
    "calibration_transfer": (FieldRole.EVENT_ID, FieldRole.LABEL),
    "similarity_graph": (FieldRole.TIMESTAMP,),          # + an entity, checked below
    "c1_max_span": (FieldRole.TIMESTAMP,),
    "e_actor_infra": (),                                  # actor, checked below
    "campaign_metrics": (),                               # campaign ids, checked below
}


@dataclass(frozen=True)
class Capability:
    name: str
    status: str
    reason: str
    missing: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {"capability": self.name, "status": self.status,
                "reason": self.reason, "missing": list(self.missing)}


def field_census(dataset) -> dict:
    """Which structural roles this dataset declares. Pure observation."""
    s = dataset.schema
    return {
        "event_id": s.names(FieldRole.EVENT_ID),
        "timestamp": s.names(FieldRole.TIMESTAMP),
        "entity": s.names(FieldRole.ENTITY),
        "endpoint_src": s.names(FieldRole.ENDPOINT_SRC),
        "endpoint_dst": s.names(FieldRole.ENDPOINT_DST),
        "activity": s.names(FieldRole.ACTIVITY),
        "label": s.names(FieldRole.LABEL),
        "attack_family": s.names(FieldRole.ATTACK_FAMILY),
    }


def has_any_entity(census: dict) -> bool:
    return bool(census["entity"] or census["endpoint_src"] or census["endpoint_dst"])


def has_actor(census: dict) -> bool:
    """An ACTOR is a principal (user/account), not a machine or an endpoint.

    `ENTITY` may hold a host or a device; only a dataset that declares an actor
    identity can exercise E-ACTOR-INFRA, whose whole premise is "two DIFFERENT
    people on one shared server".
    """
    return any("user" in n.lower() or "account" in n.lower() or "actor" in n.lower()
               for n in census["entity"])


def assess(dataset) -> dict:
    """Every capability verdict for one dataset, with reasons attached."""
    c = field_census(dataset)
    caps: list[Capability] = []

    labelled = bool(c["label"])
    caps.append(Capability(
        "event_detection",
        SUPPORTED if labelled else UNAVAILABLE,
        "event ids and labels present" if labelled else "no LABEL column",
        () if labelled else ("label",)))

    caps.append(Capability(
        "calibration_transfer",
        SUPPORTED if labelled else UNAVAILABLE,
        ("a percentile-rank budget can be applied and its realised FPR measured"
         if labelled else "no LABEL column: FPR is undefined"),
        () if labelled else ("label",)))

    ts, ent = bool(c["timestamp"]), has_any_entity(c)
    if ts and ent:
        sim = Capability("similarity_graph", SUPPORTED,
                         "timestamps and entities present")
    elif ts and not ent:
        sim = Capability("similarity_graph", UNAVAILABLE,
                         "timestamps present but NO entity of any kind, so no "
                         "shared-entity edge can ever be formed", ("entity",))
    elif ent and not ts:
        sim = Capability("similarity_graph", UNAVAILABLE,
                         "entities present but NO timestamp, and every edge "
                         "requires |dt| <= WINDOW", ("timestamp",))
    else:
        sim = Capability("similarity_graph", UNAVAILABLE,
                         "neither timestamps nor entities", ("timestamp", "entity"))
    caps.append(sim)

    if not ts:
        c1 = Capability("c1_max_span", UNAVAILABLE,
                        "MAX_SPAN is a temporal bound and there is no timestamp",
                        ("timestamp",))
    elif sim.status != SUPPORTED:
        c1 = Capability("c1_max_span", UNAVAILABLE,
                        "timestamps exist but no similarity graph can be built, "
                        "so no component ever forms for MAX_SPAN to bound",
                        sim.missing)
    else:
        c1 = Capability("c1_max_span", SUPPORTED, "timestamps and components available")
    caps.append(c1)

    actor = has_actor(c)
    caps.append(Capability(
        "e_actor_infra",
        SUPPORTED if actor else UNAVAILABLE,
        ("actor identity declared" if actor else
         "NO actor/user field exists; the rule's premise (two different people "
         "sharing infrastructure) is not expressible"),
        () if actor else ("actor",)))

    caps.append(Capability(
        "campaign_metrics", UNAVAILABLE,
        "per-event attack labels only; no campaign identity, so merging, "
        "fragmentation and contamination are undefined",
        ("campaign_id",)))

    verdicts = {c_.name: c_ for c_ in caps}
    assembly = [n for n in ("similarity_graph", "c1_max_span", "e_actor_infra",
                            "campaign_metrics") if verdicts[n].status != SUPPORTED]
    return {
        "field_census": c,
        "capabilities": [c_.to_dict() for c_ in caps],
        "assembly_validation": (UNAVAILABLE if assembly else SUPPORTED),
        "assembly_blockers": assembly,
        "detector_validation": verdicts["event_detection"].status,
    }


#: Failure taxonomy (§T). F5 is a CORPUS limitation, not a PRAHARÍ defect, and
#: the distinction is preserved deliberately.
FAILURE_CLASSES = {
    "F1": "detector failure",
    "F2": "event-selection failure",
    "F3": "assembly failure",
    "F4": "campaign-boundary failure",
    "F5": "schema/entity incompatibility (corpus limitation, not a PRAHARÍ defect)",
    "F6": "calibration failure",
    "F7": "distribution-shift failure",
    "F8": "unknown/missing actor failure",
}


def classify_failure(capability: str, status: str) -> str | None:
    """Map an unmet capability onto the declared taxonomy."""
    if status == SUPPORTED:
        return None
    return {
        "similarity_graph": "F5", "c1_max_span": "F5",
        "e_actor_infra": "F5", "campaign_metrics": "F5",
        "event_detection": "F1", "calibration_transfer": "F6",
    }.get(capability, "F5")
