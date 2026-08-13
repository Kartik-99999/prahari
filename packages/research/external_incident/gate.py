#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 14 — candidate registry and the two-track capability gate.

THE DISTINCTION THIS MODULE EXISTS TO ENFORCE
---------------------------------------------
There are two completely different statements one can make about a dataset:

    "this dataset is on disk, I read its schema, here is its fingerprint"
    "this dataset is described in the literature as having X"

The first is a measurement. The second is a research lead. Phase 11 and 12 both
turned on measurements, and a registry that let a documented-but-unacquired
dataset contribute a capability flag would quietly convert leads into evidence.
So `VerificationStatus` is a required field, and `assembly_ready()` refuses any
candidate that is not `ACQUIRED_AND_VERIFIED` — regardless of how good its
documented capabilities look.

TWO TRACKS, NOT ONE VERDICT
---------------------------
A corpus with timestamps and campaign labels but no actors can still test C1.
Collapsing that into a single "ready / not ready" bit would discard a usable
dataset because it fails a test it was never required to pass. Missing actor
semantics therefore yield UNAVAILABLE for TRACK 2 while TRACK 1 proceeds.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class VerificationStatus(str, Enum):
    ACQUIRED_AND_VERIFIED = "ACQUIRED_AND_VERIFIED"
    DOCUMENTED_NOT_ACQUIRED = "DOCUMENTED_NOT_ACQUIRED"
    UNREACHABLE = "UNREACHABLE"


class GateStatus(str, Enum):
    READY = "ASSEMBLY_EVALUATION_READY"
    BLOCKED = "ASSEMBLY_EVALUATION_BLOCKED"
    UNAVAILABLE = "UNAVAILABLE"


#: TRACK 1 tests C1: temporal integrity needs time, structure and campaign truth.
TRACK1_REQUIRED = ("timestamps", "entities", "campaign_labels", "benign_context",
                   "malicious_context")
#: TRACK 2 adds everything E-ACTOR-INFRA's premise depends on.
TRACK2_REQUIRED = TRACK1_REQUIRED + ("actors", "multi_actor_campaigns",
                                     "shared_infrastructure")
#: Independence is required to call ANY result external validation.
INDEPENDENCE_REQUIRED = ("independent_provenance", "annotation_provenance",
                         "licensing")

ALL_CAPABILITIES = tuple(dict.fromkeys(
    TRACK2_REQUIRED + INDEPENDENCE_REQUIRED + ("incident_labels", "redistribution")))


@dataclass
class Candidate:
    """One candidate corpus. `verification` governs what it may be used for."""

    dataset_id: str
    source: str
    verification: VerificationStatus
    licence: str = "UNKNOWN"
    provenance: str = ""
    generator: str = ""
    acquisition: str = ""
    capabilities: dict = field(default_factory=dict)
    notes: str = ""

    def __post_init__(self):
        for c in ALL_CAPABILITIES:
            self.capabilities.setdefault(c, "UNKNOWN")

    @property
    def is_measured(self) -> bool:
        """Only an acquired-and-verified dataset carries measurements."""
        return self.verification is VerificationStatus.ACQUIRED_AND_VERIFIED

    @property
    def capability_status(self) -> str:
        return ("MEASURED" if self.is_measured
                else "UNVERIFIED_CLAIM_FROM_DOCUMENTATION")

    def missing(self, required) -> tuple[str, ...]:
        return tuple(r for r in required if self.capabilities.get(r) != "AVAILABLE")

    def to_dict(self) -> dict:
        return {"dataset_id": self.dataset_id, "source": self.source,
                "verification": self.verification.value,
                "capability_status": self.capability_status,
                "licence": self.licence, "provenance": self.provenance,
                "generator": self.generator, "acquisition": self.acquisition,
                "capabilities": dict(self.capabilities), "notes": self.notes}


def independence(cand: Candidate, own_generators=("prahari", "phase12.synthetic")) -> dict:
    """§C — is this genuinely independent of the system under test?

    A dataset produced by PRAHARÍ's own generators, however renamed, is not
    independent validation. Neither is one whose generator is unknown: absence
    of evidence of dependence is not evidence of independence.
    """
    gen = (cand.generator or "").lower()
    same = any(g in gen for g in own_generators)
    if same:
        return {"independent": False, "reason":
                f"produced by {cand.generator!r}, the system under test"}
    if not gen:
        return {"independent": False, "reason":
                "generator provenance not documented; independence cannot be "
                "asserted (absence of evidence is not evidence of absence)"}
    if not cand.is_measured:
        return {"independent": None, "reason":
                "independence cannot be confirmed for a dataset that was never "
                "acquired; recorded as a lead, not a finding"}
    return {"independent": True, "reason": f"independent generator: {cand.generator}"}


def track_gate(cand: Candidate, track: int) -> dict:
    """Per-track readiness, naming the exact fields that block it (§E)."""
    required = TRACK1_REQUIRED if track == 1 else TRACK2_REQUIRED
    if not cand.is_measured:
        return {"track": track, "status": GateStatus.BLOCKED.value,
                "missing": list(required),
                "reason": (f"{cand.dataset_id} is {cand.verification.value}; a "
                           "dataset that was never acquired cannot be evaluated, "
                           "whatever its documentation claims")}
    miss = cand.missing(required)
    if not miss:
        return {"track": track, "status": GateStatus.READY.value, "missing": []}
    # a track blocked purely by ABSENT actor semantics is UNAVAILABLE, not FAIL
    actor_only = set(miss) <= {"actors", "multi_actor_campaigns",
                               "shared_infrastructure"}
    return {"track": track,
            "status": (GateStatus.UNAVAILABLE.value if (track == 2 and actor_only)
                       else GateStatus.BLOCKED.value),
            "missing": list(miss),
            "reason": ("actor semantics are absent, so E-ACTOR-INFRA cannot be "
                       "tested — UNAVAILABLE, not a failure"
                       if (track == 2 and actor_only)
                       else f"missing required capabilities: {list(miss)}")}


def assess(cand: Candidate) -> dict:
    ind = independence(cand)
    t1, t2 = track_gate(cand, 1), track_gate(cand, 2)
    ready_external = (t1["status"] == GateStatus.READY.value
                      and ind.get("independent") is True)
    return {
        "candidate": cand.to_dict(),
        "independence": ind,
        "track1_c1": t1,
        "track2_actor_infra": t2,
        "usable_for_external_validation": ready_external,
        "arm_C_status": ("EVALUABLE" if t2["status"] == GateStatus.READY.value
                         else t2["status"]),
    }


def registry_verdict(assessments: dict) -> dict:
    """The Phase 14 external verdict, derived rather than asserted."""
    external = [k for k, v in assessments.items()
                if v["usable_for_external_validation"]]
    t1 = [k for k, v in assessments.items()
          if v["track1_c1"]["status"] == GateStatus.READY.value]
    t2 = [k for k, v in assessments.items()
          if v["track2_actor_infra"]["status"] == GateStatus.READY.value]
    acquired = [k for k, v in assessments.items()
                if v["candidate"]["verification"]
                == VerificationStatus.ACQUIRED_AND_VERIFIED.value]
    return {
        "independent_incident_validation": (
            "AVAILABLE" if external else "INDEPENDENT_INCIDENT_VALIDATION_UNAVAILABLE"),
        "datasets_usable_externally": external,
        "track1_c1_ready": t1,
        "track2_actor_infra_ready": t2,
        "acquired_and_verified": acquired,
        "public_incident_corpus_status": (
            "AVAILABLE" if external else "UNAVAILABLE"),
        "baseline_v2": "NOT_JUSTIFIED",
        "note": ("a DOCUMENTED_NOT_ACQUIRED candidate is a research lead, not "
                 "evidence, and cannot move any claim status"),
    }


#: Failure taxonomy (§O). F8 is the Phase 13 discovery, given a name.
FAILURE_CLASSES = {
    "F1": "detector failure",
    "F2": "event-selection failure",
    "F3": "assembly failure",
    "F4": "campaign-boundary failure",
    "F5": "schema/entity incompatibility",
    "F6": "calibration failure",
    "F7": "distribution-shift failure",
    "F8": ("actor ambiguity — a rule cannot distinguish multiple compromised "
           "actors within one campaign from multiple campaigns sharing "
           "infrastructure"),
    "F9": "provenance / independence failure",
}


def classify(cand_assessment: dict) -> list[str]:
    """Which failure classes explain why this candidate cannot be used."""
    out = []
    c = cand_assessment["candidate"]
    if c["verification"] != VerificationStatus.ACQUIRED_AND_VERIFIED.value:
        out.append("F9")
    miss = set(cand_assessment["track1_c1"]["missing"]) | set(
        cand_assessment["track2_actor_infra"]["missing"])
    if miss & {"timestamps", "entities"}:
        out.append("F5")
    if miss & {"campaign_labels", "incident_labels"}:
        out.append("F4")
    if miss & {"actors", "multi_actor_campaigns"}:
        out.append("F8")
    if cand_assessment["independence"].get("independent") is not True:
        out.append("F9")
    return sorted(set(out))
