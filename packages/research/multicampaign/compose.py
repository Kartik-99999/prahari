#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 7 — deterministic multi-campaign composition.

Phase 6 could not test fragmentation or campaign merging because every existing
scenario contains exactly ONE campaign. This module composes two campaigns from
the EXISTING generators, without inventing an attack model and without altering
a single event's content.

WHY THIS COMPOSITION IS VALID (measured, not assumed)
-----------------------------------------------------
`scenario2.yaml` is a strict SUPERSET of `scenario.yaml`: same CIDR
(10.10.0.0/16), same domain, identical host IPs, and s1's users and hosts all
appear in s2's. The two campaigns therefore inhabit the SAME network and
scenario2.yaml is a valid host map for both.

Measured entity overlap between the two campaigns' malicious events:

    s1 APT      users {admin.it, exam.clerk}   hosts {DB-EXAMS, DC01, WS03}
    s2 insider  users {data.analyst}           hosts {DB-EXAMS, FILESVR, WS05}
    shared host DB-EXAMS; shared users NONE

That gives "two campaigns sharing a host but not a user" for free. Two runs of
the SAME generator at different seeds share both the user and the host, since
the attack entities are module constants (`INSIDER = "data.analyst"`,
`INSIDER_WS = "WS05"`), not seed-dependent.

WHAT IS NOT CONSTRUCTIBLE, AND WHY IT IS REPORTED RATHER THAN FAKED
------------------------------------------------------------------
"Two campaigns sharing a USER but not a host" cannot be built: no pair of
available campaigns shares a user, and the attack entities are hard-coded. The
only ways to force it would be to modify the generator or to rewrite an event's
`actor.user` — both forbidden. The runner reports
MULTI_CAMPAIGN_SHARED_USER_UNAVAILABLE.

DISCIPLINE
----------
Events are copied verbatim. The ONLY mutations are:
  * `timestamp` shifted by a DECLARED offset for campaign B (whole-campaign
    translation preserves every intra-campaign interval, which is what keeps the
    causal structure intact);
  * `campaign_id` attached to the GROUND TRUTH, never to the event.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np


class CompositionError(RuntimeError):
    pass


@dataclass
class CampaignSpec:
    """Declared BEFORE generation. Persisted with the composed scenario."""

    name: str
    source: str                 # 's1' | 's2'
    seed: int
    role: str                   # 'A' | 'B'
    offset_days: float = 0.0

    def to_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class CompositionSpec:
    composition_id: str
    description: str
    background_from: str        # which source supplies the benign background
    campaigns: list[CampaignSpec] = field(default_factory=list)
    expected_ground_truth_incidents: int = 2
    rationale: str = ""

    def to_dict(self) -> dict:
        return {"composition_id": self.composition_id,
                "description": self.description,
                "background_from": self.background_from,
                "campaigns": [c.to_dict() for c in self.campaigns],
                "expected_ground_truth_incidents": self.expected_ground_truth_incidents,
                "rationale": self.rationale}


def _load(events_path: Path, gt_path: Path) -> tuple[list[dict], set[str], dict]:
    events = [json.loads(x) for x in Path(events_path).read_text().splitlines() if x.strip()]
    gt = json.loads(Path(gt_path).read_text())
    return events, {e["event_id"] for e in gt["events"]}, gt


def _shift(event: dict, days: float) -> dict:
    """Whole-campaign time translation. Intra-campaign intervals are preserved."""
    if days == 0.0:
        return dict(event)
    out = dict(event)
    ts = datetime.fromisoformat(out["timestamp"])
    out["timestamp"] = (ts + timedelta(days=days)).isoformat()
    return out


def compose(spec: CompositionSpec, sources: dict[str, tuple[Path, Path]]) -> dict:
    """Build a multi-campaign event stream + ground truth. Fully deterministic.

    `sources` maps a campaign name to (events.jsonl, ground_truth.json).
    """
    bg_name = spec.background_from
    if bg_name not in sources:
        raise CompositionError(f"background source {bg_name!r} not provided")

    bg_events, bg_mal, _ = _load(*sources[bg_name])
    out_events = [e for e in bg_events if e["event_id"] not in bg_mal]

    gt_events: list[dict] = []
    seen_ids = {e["event_id"] for e in out_events}
    per_campaign = {}

    for c in spec.campaigns:
        ev, mal, gt = _load(*sources[c.name])
        mal_events = [e for e in ev if e["event_id"] in mal]
        if not mal_events:
            raise CompositionError(f"campaign {c.name} contributed no malicious events")
        gt_by_id = {g["event_id"]: g for g in gt["events"]}

        for e in mal_events:
            if e["event_id"] in seen_ids:
                raise CompositionError(
                    f"event id collision composing {c.name}: {e['event_id']}")
            shifted = _shift(e, c.offset_days)
            out_events.append(shifted)
            seen_ids.add(e["event_id"])
            g = dict(gt_by_id[e["event_id"]])
            g["campaign_id"] = c.role
            g["campaign_name"] = c.name
            g["timestamp"] = shifted["timestamp"]
            gt_events.append(g)
        per_campaign[c.role] = {"name": c.name, "source": c.source, "seed": c.seed,
                                "offset_days": c.offset_days,
                                "malicious_events": len(mal_events)}

    out_events.sort(key=lambda e: (e["timestamp"], e["event_id"]))
    ground_truth = {
        "scenario": f"multicampaign:{spec.composition_id}",
        "composition": spec.to_dict(),
        "total_events": len(out_events),
        "malicious_count": len(gt_events),
        "benign_count": len(out_events) - len(gt_events),
        "campaigns": per_campaign,
        "events": gt_events,
    }
    return {"events": out_events, "ground_truth": ground_truth}


def write_composition(result: dict, out_dir: Path) -> dict:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ev = out_dir / "events.jsonl"
    gt = out_dir / "ground_truth.json"
    ev.write_text("".join(json.dumps(e) + "\n" for e in result["events"]))
    gt.write_text(json.dumps(result["ground_truth"], indent=2))
    return {"events": ev, "ground_truth": gt}


# --------------------------------------------------------------------------
# multi-campaign incident metrics
# --------------------------------------------------------------------------
def campaign_metrics(incidents: list[dict], campaign_of: dict[str, str]) -> dict:
    """Fragmentation, merging and contamination for >1 ground-truth campaign.

      fragmentation  one campaign split across several predicted incidents
      merging        several campaigns combined into ONE predicted incident
      contamination  benign events inside a campaign-bearing incident

    All three are needed: a method that merges everything scores perfectly on
    fragmentation, and one that emits singletons scores perfectly on merging.
    """
    campaigns = sorted(set(campaign_of.values()))
    per_c = {c: {"events": sum(1 for v in campaign_of.values() if v == c),
                 "recovered": 0, "fragments": 0, "incidents": []} for c in campaigns}

    merged_incidents = 0
    contamination = 0
    cross_pairs = set()

    for i, incidentn in enumerate(incidents):
        members = set(incidentn["member_event_ids"])
        present = {}
        for e in members:
            c = campaign_of.get(e)
            if c:
                present[c] = present.get(c, 0) + 1
        if not present:
            continue
        contamination += len(members) - sum(present.values())
        for c, n in present.items():
            per_c[c]["recovered"] += n
            per_c[c]["fragments"] += 1
            per_c[c]["incidents"].append({"rank": i + 1, "events": n,
                                          "size": len(members)})
        if len(present) > 1:
            merged_incidents += 1
            for a in present:
                for b in present:
                    if a < b:
                        cross_pairs.add((a, b))

    n_pairs = len(campaigns) * (len(campaigns) - 1) // 2
    total_mal = sum(v["events"] for v in per_c.values())
    total_rec = sum(v["recovered"] for v in per_c.values())

    return {
        "campaigns": campaigns,
        "per_campaign": {
            c: {"events": v["events"], "recovered": v["recovered"],
                "recall": round(v["recovered"] / max(1, v["events"]), 5),
                "fragmentation": v["fragments"],
                "incidents": v["incidents"][:6]}
            for c, v in per_c.items()},
        "campaign_recall": round(total_rec / max(1, total_mal), 5),
        "mean_fragmentation": round(
            float(np.mean([v["fragments"] for v in per_c.values()])), 4),
        "max_fragmentation": max((v["fragments"] for v in per_c.values()), default=0),
        "merged_incidents": merged_incidents,
        "cross_campaign_merge_pairs": sorted(f"{a}+{b}" for a, b in cross_pairs),
        "cross_campaign_merge_rate": round(len(cross_pairs) / max(1, n_pairs), 5),
        "campaign_separation_rate": round(1 - len(cross_pairs) / max(1, n_pairs), 5),
        "contamination_benign_events": contamination,
        "contamination_rate": round(
            contamination / max(1, contamination + total_rec), 5),
    }


# --------------------------------------------------------------------------
# partial observation
# --------------------------------------------------------------------------
def mask_events(event_ids: list[str], fraction: float, seed: int) -> set[str]:
    """Deterministic, LABEL-INDEPENDENT event masking.

    Masking is uniform over ALL events and never consults ground truth, so the
    malicious mask rate matches the overall rate in expectation. A test asserts
    this — selectively hiding malicious events would manufacture the very
    weak-signal condition the experiment is trying to measure.
    """
    if not 0.0 <= fraction < 1.0:
        raise ValueError("fraction must be in [0, 1)")
    rng = np.random.default_rng(seed)
    keep = rng.random(len(event_ids)) >= fraction
    return {e for e, k in zip(event_ids, keep) if not k}
