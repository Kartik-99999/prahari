#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 12 — corpus validation, canonicalisation, leakage guards.

The contract is only worth having if it is enforced. These checks are meant to
FAIL loudly: a corpus that half-satisfies the schema is more dangerous than one
that obviously does not, because it will silently produce numbers.
"""

from __future__ import annotations

import ast
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from packages.research.corpus.schema import (
    ActorStatus,
    GroundTruth,
    IREvent,
    SchemaViolation,
)


class LabelLeakage(SchemaViolation):
    """A label reached the production path. Never a warning."""


#: Symbols that must never appear in code that builds or assembles events.
LABEL_SYMBOLS = frozenset({
    "campaign_id", "campaign_of", "incident_id", "ground_truth", "groundtruth",
    "malicious_event_ids", "anomaly_label", "attack_label", "is_malicious",
    "y_true", "labels",
})


@dataclass
class Corpus:
    """Events plus provenance. Ground truth is deliberately NOT a member.

    Keeping ground truth out of the corpus object is the structural half of the
    leakage guarantee: code holding a `Corpus` has nothing to leak.
    """

    corpus_id: str
    events: tuple[IREvent, ...]
    provenance: object

    def event_ids(self) -> tuple[str, ...]:
        return tuple(e.event_id for e in self.events)

    def to_dict(self) -> dict:
        return {"corpus_id": self.corpus_id,
                "provenance": self.provenance.to_dict(),
                "n_events": len(self.events),
                "events": [e.to_dict() for e in self.events]}


def validate_events(events) -> dict:
    """Structural checks over an event stream. Raises on any breach."""
    if not events:
        raise SchemaViolation("corpus contains no events")
    ids = [e.event_id for e in events]
    if len(set(ids)) != len(ids):
        dupes = sorted({i for i in ids if ids.count(i) > 1})[:5]
        raise SchemaViolation(f"duplicate event_ids: {dupes}")
    for e in events:
        if e.actor_status == ActorStatus.KNOWN.value and not e.actor_value:
            raise SchemaViolation(f"{e.event_id}: KNOWN actor without a value")
        if e.actor_status != ActorStatus.KNOWN.value and e.actor_value is not None:
            raise LabelLeakage(
                f"{e.event_id}: actor_value present for {e.actor_status}")
    times = [e.timestamp for e in events]
    return {
        "n_events": len(events),
        "first_seen": min(times).isoformat(),
        "last_seen": max(times).isoformat(),
        "span_days": round((max(times) - min(times)).total_seconds() / 86400.0, 6),
        "actor_states": {s.value: sum(1 for e in events if e.actor_status == s.value)
                         for s in ActorStatus},
        "n_entities": sum(len(e.entities) for e in events),
        "entity_types": sorted({en.entity_type.value for e in events
                                for en in e.entities}),
    }


def validate_ground_truth(gt: GroundTruth, events) -> dict:
    """Ground truth must reference only events that exist, and be self-consistent."""
    known = {e.event_id for e in events}
    unknown = sorted(gt.malicious_event_ids - known)
    if unknown:
        raise SchemaViolation(
            f"ground truth references {len(unknown)} unknown event(s): {unknown[:5]}")
    for inc in gt.incidents:
        missing = sorted(set(inc.event_ids) - known)
        if missing:
            raise SchemaViolation(
                f"{inc.incident_id} references unknown events: {missing[:5]}")
    camp_ids = {c.campaign_id for c in gt.campaigns}
    for inc in gt.incidents:
        if inc.campaign_id is not None and inc.campaign_id not in camp_ids:
            raise SchemaViolation(
                f"{inc.incident_id} references undeclared campaign "
                f"{inc.campaign_id!r}")
    for eid, cid in gt.campaign_of.items():
        if eid not in known:
            raise SchemaViolation(f"campaign_of references unknown event {eid!r}")
        if cid not in camp_ids:
            raise SchemaViolation(f"campaign_of references undeclared campaign {cid!r}")
    return {
        "n_malicious": len(gt.malicious_event_ids),
        "n_campaigns": len(gt.campaigns),
        "n_incidents": len(gt.incidents),
        "confidence_levels": sorted(c.value for c in gt.confidence_levels()),
        "multi_campaign": len(gt.campaigns) > 1,
    }


def canonicalise(events) -> tuple[IREvent, ...]:
    """Deterministic ordering: (timestamp, event_id). Content-derived only."""
    return tuple(sorted(events, key=lambda e: (e.timestamp, e.event_id)))


def corpus_fingerprint(events, gt: GroundTruth | None = None) -> dict:
    """Content hashes for the corpus and, separately, its ground truth.

    Hashed apart so a corpus can be distributed and verified WITHOUT its labels.
    """
    from packages.datasets.fingerprint import sha256_json

    ev = [e.to_dict() for e in canonicalise(events)]
    out = {"events_sha256": sha256_json(ev), "n_events": len(ev)}
    if gt is not None:
        out["ground_truth_sha256"] = sha256_json(gt.to_dict())
    return out


def assert_no_label_in_event(event: IREvent) -> None:
    """An IREvent has no label field; this catches monkey-patched additions."""
    for bad in LABEL_SYMBOLS:
        if hasattr(event, bad):
            raise LabelLeakage(f"{event.event_id}: event carries {bad!r}")


def assert_module_label_free(path: Path) -> None:
    """Static guard: a production module must not even NAME a label symbol."""
    tree = ast.parse(Path(path).read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in LABEL_SYMBOLS:
            raise LabelLeakage(f"{path}: references {node.id!r}")
        if isinstance(node, ast.Attribute) and node.attr in LABEL_SYMBOLS:
            raise LabelLeakage(f"{path}: references attribute {node.attr!r}")
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.value in LABEL_SYMBOLS:
                raise LabelLeakage(f"{path}: string literal {node.value!r}")


def write_corpus(corpus: Corpus, gt: GroundTruth, out_dir: Path) -> dict:
    """Persist events and ground truth as SEPARATE files.

    Separate files, not separate keys: a consumer can be handed the event file
    alone and be structurally unable to see the labels.
    """
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ev_path = out_dir / "events.json"
    gt_path = out_dir / "ground_truth.json"
    ev_path.write_text(json.dumps(corpus.to_dict(), indent=2, default=str))
    gt_path.write_text(json.dumps(gt.to_dict(), indent=2, default=str))
    fp = corpus_fingerprint(corpus.events, gt)
    (out_dir / "fingerprint.json").write_text(json.dumps(fp, indent=2))
    return {"events": str(ev_path), "ground_truth": str(gt_path), **fp}


def utc(y, m, d, hh=0, mm=0, ss=0) -> datetime:
    return datetime(y, m, d, hh, mm, ss)
