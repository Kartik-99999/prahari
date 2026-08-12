#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 12 — dataset tiers and annotation provenance.

WHY TIERS ARE A TYPE AND NOT A COMMENT
--------------------------------------
The single most damaging thing this project could do to its own credibility is
describe a synthetic corpus as external evidence. Phase 11 refused to do it once
already, by declining to substitute PRAHARÍ's own `ot` scenario for an
independent OT capture. Making the tier a required, typed field on every corpus
means the claim a corpus can support is carried WITH the corpus rather than
remembered by whoever writes the paragraph.

ANNOTATION SOURCES ARE NOT INTERCHANGEABLE
------------------------------------------
"Vendor said so", "a red team recorded what it did", and "a heuristic derived it"
are three different epistemic situations. Collapsing them into "ground truth"
would let the weakest one inherit the authority of the strongest, so the source
is recorded per annotation and confidence levels are never silently mixed.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from packages.research.corpus.schema import Confidence, SchemaViolation


class Tier(str, Enum):
    """What kind of evidence a corpus can support. Never conflated."""

    TIER_0_SYNTHETIC = "TIER_0_SYNTHETIC"
    TIER_1_CONTROLLED = "TIER_1_CONTROLLED_LAB_OR_HIL"
    TIER_2_PUBLIC_REAL = "TIER_2_PUBLIC_REAL_WORLD"
    TIER_3_OPERATIONAL = "TIER_3_OPERATIONAL_IR"


#: The ONLY claim each tier may support. Used to reject overreach mechanically.
TIER_CLAIMS = {
    Tier.TIER_0_SYNTHETIC: (
        "property, invariant, adversarial and regression testing only; "
        "NEVER external validation and NEVER evidence of generalization"),
    Tier.TIER_1_CONTROLLED: (
        "controlled-environment evidence; NOT operational validation"),
    Tier.TIER_2_PUBLIC_REAL: (
        "external validation on real-world data, within the limits of its schema"),
    Tier.TIER_3_OPERATIONAL: (
        "operational validation in a production incident-response setting"),
}


class AnnotationSource(str, Enum):
    VENDOR = "VENDOR_ANNOTATION"
    DATASET_GROUND_TRUTH = "DATASET_GROUND_TRUTH"
    MANUAL_ANALYST = "MANUAL_ANALYST_ANNOTATION"
    PURPLE_TEAM = "PURPLE_TEAM_EXERCISE"
    SYNTHETIC_GENERATOR = "SYNTHETIC_GENERATOR"
    DERIVED = "DERIVED_LABEL"


#: Default confidence per source. A derived label cannot be GOLD.
SOURCE_MAX_CONFIDENCE = {
    AnnotationSource.PURPLE_TEAM: Confidence.GOLD,
    AnnotationSource.SYNTHETIC_GENERATOR: Confidence.GOLD,
    AnnotationSource.DATASET_GROUND_TRUTH: Confidence.GOLD,
    AnnotationSource.MANUAL_ANALYST: Confidence.SILVER,
    AnnotationSource.VENDOR: Confidence.SILVER,
    AnnotationSource.DERIVED: Confidence.BRONZE,
}
_ORDER = {Confidence.BRONZE: 0, Confidence.SILVER: 1, Confidence.GOLD: 2}


class LicenceStatus(str, Enum):
    OPEN = "OPEN"                 # documented, redistributable
    RESEARCH_ONLY = "RESEARCH_ONLY"
    ATTRIBUTION = "ATTRIBUTION_REQUIRED"
    RESTRICTED = "RESTRICTED"     # no redistribution
    UNKNOWN = "UNKNOWN"           # => BLOCKED
    BLOCKED = "BLOCKED"


@dataclass(frozen=True)
class AnnotationProvenance:
    """Who produced a label, how, when, and how much it can be trusted."""

    produced_by: str
    source: AnnotationSource
    produced_at: datetime
    method: str
    confidence: Confidence
    version: str = "1"

    def __post_init__(self):
        if not self.produced_by or not self.method:
            raise SchemaViolation(
                "annotation provenance requires produced_by and method — an "
                "unattributed label is not evidence")
        cap = SOURCE_MAX_CONFIDENCE[self.source]
        if _ORDER[self.confidence] > _ORDER[cap]:
            raise SchemaViolation(
                f"{self.source.value} cannot support {self.confidence.value}; "
                f"maximum is {cap.value}")

    def to_dict(self) -> dict:
        return {"produced_by": self.produced_by, "source": self.source.value,
                "produced_at": self.produced_at.isoformat(), "method": self.method,
                "confidence": self.confidence.value, "version": self.version}


@dataclass(frozen=True)
class CorpusProvenance:
    """Everything needed to decide whether a corpus may be used, and for what."""

    corpus_id: str
    tier: Tier
    source: str
    licence: LicenceStatus
    acquisition: str
    acquired_at: datetime
    citation: str = ""
    notes: str = ""

    def __post_init__(self):
        if not self.corpus_id or not self.source:
            raise SchemaViolation("corpus_id and source are required")
        if not self.acquisition:
            raise SchemaViolation(
                f"{self.corpus_id}: acquisition method must be reproducible and "
                "documented")

    @property
    def usable(self) -> bool:
        """A corpus with ambiguous licensing is BLOCKED, not 'probably fine'."""
        return self.licence not in (LicenceStatus.UNKNOWN, LicenceStatus.BLOCKED)

    @property
    def supports_claim(self) -> str:
        return TIER_CLAIMS[self.tier]

    @property
    def is_external_evidence(self) -> bool:
        """Only TIER 2+ is external. TIER 0 and 1 are not, by definition."""
        return self.tier in (Tier.TIER_2_PUBLIC_REAL, Tier.TIER_3_OPERATIONAL)

    def to_dict(self) -> dict:
        return {"corpus_id": self.corpus_id, "tier": self.tier.value,
                "source": self.source, "licence": self.licence.value,
                "acquisition": self.acquisition,
                "acquired_at": self.acquired_at.isoformat(),
                "citation": self.citation, "notes": self.notes,
                "usable": self.usable, "is_external_evidence": self.is_external_evidence,
                "supports_claim": self.supports_claim}


def assert_not_overclaimed(prov: CorpusProvenance, claim: str) -> None:
    """Reject describing a corpus as more than its tier permits.

    Called wherever a result is about to be labelled; a synthetic corpus asked to
    support an external-validation claim raises rather than being footnoted.
    """
    external_words = ("external validation", "independent validation",
                      "generalization", "generalisation", "operational validation")
    lowered = claim.lower()
    if not prov.is_external_evidence and any(w in lowered for w in external_words):
        raise SchemaViolation(
            f"{prov.corpus_id} is {prov.tier.value} and cannot support the claim "
            f"{claim!r}. It supports: {prov.supports_claim}")
    if prov.tier is not Tier.TIER_3_OPERATIONAL and "operational validation" in lowered:
        raise SchemaViolation(
            f"{prov.corpus_id} is {prov.tier.value}; operational validation "
            "requires TIER_3_OPERATIONAL")
