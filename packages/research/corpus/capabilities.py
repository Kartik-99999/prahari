#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 12 — capability flags and the blocker registry.

NO SINGLE READINESS SCORE
-------------------------
A scalar "dataset quality" number would let a missing actor field be averaged
away against a permissive licence, and the missing actor field is precisely why
Phase 11 could not validate assembly. So the twelve capabilities stay
independent, and a corpus is described by WHICH ones it has, not by how many.

THE BLOCKER REGISTRY
--------------------
Every gap becomes a durable record with a possible resolution and an owner. That
is what turns "assembly cannot be validated" from a complaint into a work list
someone can act on.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Flag(str, Enum):
    AVAILABLE = "AVAILABLE"
    PARTIAL = "PARTIAL"
    UNAVAILABLE = "UNAVAILABLE"
    UNKNOWN = "UNKNOWN"


#: The twelve declared capabilities (§I). Order is stable for reporting.
CAPABILITIES = (
    "timestamps", "entities", "actors", "campaign_labels", "incident_labels",
    "benign_context", "malicious_context", "multi_campaign",
    "independent_provenance", "annotation_provenance", "licensing",
    "redistribution",
)

#: What each PRAHARÍ claim needs. Used to explain a verdict rather than assert it.
CLAIM_REQUIREMENTS = {
    "detector_evaluation": ("malicious_context", "benign_context"),
    "calibration_evaluation": ("malicious_context", "benign_context"),
    "similarity_graph": ("timestamps", "entities"),
    "c1_max_span": ("timestamps", "entities"),
    "e_actor_infra": ("actors", "entities", "timestamps"),
    "campaign_separation": ("campaign_labels", "timestamps", "entities"),
    "incident_quality": ("incident_labels", "timestamps", "entities"),
    "multi_campaign_assembly": ("campaign_labels", "multi_campaign",
                                "timestamps", "entities"),
    "external_validation": ("independent_provenance",),
}


@dataclass
class CapabilityMatrix:
    """Capability flags for one corpus, plus the claims they do or don't unlock."""

    corpus_id: str
    flags: dict = field(default_factory=dict)

    def __post_init__(self):
        for c in CAPABILITIES:
            self.flags.setdefault(c, Flag.UNKNOWN)

    def set(self, name: str, flag: Flag) -> "CapabilityMatrix":
        if name not in CAPABILITIES:
            raise KeyError(f"unknown capability {name!r}")
        self.flags[name] = flag
        return self

    def satisfies(self, claim: str) -> tuple[bool, tuple[str, ...]]:
        """Can this corpus support `claim`? Returns (verdict, missing capabilities).

        PARTIAL counts as missing: a claim resting on partial actor coverage
        needs its own stratified analysis, not a blanket pass.
        """
        req = CLAIM_REQUIREMENTS[claim]
        missing = tuple(r for r in req if self.flags.get(r) is not Flag.AVAILABLE)
        return (not missing), missing

    def claim_report(self) -> dict:
        out = {}
        for claim in CLAIM_REQUIREMENTS:
            ok, missing = self.satisfies(claim)
            out[claim] = {
                "supported": ok,
                "missing": list(missing),
                "missing_flags": {m: self.flags[m].value for m in missing},
            }
        return out

    def to_dict(self) -> dict:
        return {"corpus_id": self.corpus_id,
                "flags": {k: v.value for k, v in self.flags.items()},
                "claims": self.claim_report()}


# --------------------------------------------------------------------------
# blocker registry
# --------------------------------------------------------------------------
class BlockerStatus(str, Enum):
    OPEN = "OPEN"
    MITIGATED = "MITIGATED"
    RESOLVED = "RESOLVED"
    WONT_FIX = "WONT_FIX"


@dataclass(frozen=True)
class Blocker:
    blocker_id: str
    dataset: str
    missing_capability: str
    why_it_matters: str
    possible_resolution: str
    legal_status: str
    owner: str
    status: BlockerStatus = BlockerStatus.OPEN

    def to_dict(self) -> dict:
        return {"blocker_id": self.blocker_id, "dataset": self.dataset,
                "missing_capability": self.missing_capability,
                "why_it_matters": self.why_it_matters,
                "possible_resolution": self.possible_resolution,
                "legal_status": self.legal_status, "owner": self.owner,
                "status": self.status.value}


#: Canonical blocker classes (§T).
BLOCKER_CLASSES = {
    "B1": "no actor field",
    "B2": "no timestamp",
    "B3": "no campaign labels",
    "B4": "no incident labels",
    "B5": "licence unclear",
    "B6": "single campaign only",
    "B7": "same generator as the system under test",
}


def build_registry(matrices: dict) -> list[Blocker]:
    """Derive the blocker registry mechanically from the capability matrices.

    Deriving rather than hand-writing it means the registry cannot drift from
    the measurements that justify it.
    """
    out: list[Blocker] = []
    spec = [
        ("B1", "actors", "no actor field",
         "E-ACTOR-INFRA's premise (two different principals sharing "
         "infrastructure) is not expressible, so the rule cannot be evaluated",
         "obtain a corpus with authenticated principal identity, or an "
         "explicitly documented device->owner mapping from the source"),
        ("B2", "timestamps", "no timestamp",
         "every similarity edge requires |dt| <= WINDOW and C1 bounds a time "
         "span, so neither can run",
         "obtain event-level logs retaining original event time; never derive "
         "time from row order"),
        ("B3", "campaign_labels", "no campaign labels",
         "campaign merging, fragmentation and separation are undefined without "
         "campaign identity",
         "purple-team exercise records, or a corpus published with campaign "
         "annotation and its provenance"),
        ("B4", "incident_labels", "no incident labels",
         "incident purity and contamination cannot be scored",
         "analyst-annotated incident grouping with recorded confidence"),
        ("B6", "multi_campaign", "single campaign only",
         "cross-campaign contamination cannot arise, so the defect class Phase "
         "8-10 studied is unobservable",
         "a capture containing two or more concurrent campaigns"),
    ]
    for bid, cap, missing, why, fix in spec:
        for corpus_id, m in matrices.items():
            if m.flags.get(cap) is Flag.AVAILABLE:
                continue
            out.append(Blocker(
                blocker_id=f"{bid}:{corpus_id}", dataset=corpus_id,
                missing_capability=missing, why_it_matters=why,
                possible_resolution=fix,
                legal_status=("n/a — schema gap, not a licensing gap"),
                owner="PRAHARÍ research", status=BlockerStatus.OPEN))
    return sorted(out, key=lambda b: b.blocker_id)
