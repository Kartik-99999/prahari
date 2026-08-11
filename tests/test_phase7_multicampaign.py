#!/usr/bin/env python3
"""Phase 7 gates — multi-campaign composition, masking and merge forensics.

The composition is only trustworthy if it cannot quietly invent an attack. These
gates assert that events are copied verbatim, that the only mutations are the
declared timestamp offset and a ground-truth-side campaign id, and that masking
never prefers malicious events.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
import pytest

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from packages.research.multicampaign import compose as MC  # noqa: E402
from packages.research.multicampaign import merge_forensics as MF  # noqa: E402


def _write(tmp: Path, name: str, n_benign: int, n_mal: int, base: datetime,
           user: str, host: str):
    d = tmp / name
    d.mkdir(parents=True, exist_ok=True)
    events, gt = [], []
    for i in range(n_benign):
        events.append({"event_id": f"{name}-B{i:03d}",
                       "timestamp": (base + timedelta(hours=i)).isoformat(),
                       "actor": {"user": "normal.user"}, "host": "WS01",
                       "activity": "logon"})
    for i in range(n_mal):
        eid = f"{name}-M{i:03d}"
        events.append({"event_id": eid,
                       "timestamp": (base + timedelta(hours=100 + i)).isoformat(),
                       "actor": {"user": user}, "host": host, "activity": "exfil"})
        gt.append({"event_id": eid, "technique": "T1041",
                   "timestamp": (base + timedelta(hours=100 + i)).isoformat()})
    (d / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events))
    (d / "ground_truth.json").write_text(json.dumps({"events": gt}))
    return d / "events.jsonl", d / "ground_truth.json"


@pytest.fixture
def sources(tmp_path):
    base = datetime(2026, 1, 1)
    return {
        "camp_a": _write(tmp_path, "camp_a", 30, 5, base, "insider.a", "HOST-X"),
        "camp_b": _write(tmp_path, "camp_b", 30, 4, base, "insider.b", "HOST-X"),
    }


@pytest.fixture
def spec():
    return MC.CompositionSpec(
        composition_id="T1", description="test", background_from="camp_a",
        campaigns=[MC.CampaignSpec("camp_a", "a", 1, "A", 0.0),
                   MC.CampaignSpec("camp_b", "b", 2, "B", 45.0)])


# GATE 3 -------------------------------------------------------------------
def test_composition_is_deterministic(sources, spec):
    a = MC.compose(spec, sources)
    b = MC.compose(spec, sources)
    assert json.dumps(a, sort_keys=True, default=str) == \
           json.dumps(b, sort_keys=True, default=str)


# GATE 4 -------------------------------------------------------------------
def test_campaign_ids_are_preserved_and_ground_truth_side_only(sources, spec):
    r = MC.compose(spec, sources)
    gt = r["ground_truth"]
    assert {g["campaign_id"] for g in gt["events"]} == {"A", "B"}
    assert gt["malicious_count"] == 9
    # the campaign id must NEVER appear on an event
    for e in r["events"]:
        assert "campaign_id" not in e
        assert "campaign_name" not in e


# GATE 5 -------------------------------------------------------------------
def test_benign_events_stay_benign_and_content_is_verbatim(sources, spec):
    r = MC.compose(spec, sources)
    orig = {}
    for name, (ev, _gt) in sources.items():
        for line in Path(ev).read_text().splitlines():
            e = json.loads(line)
            orig[e["event_id"]] = e
    mal = {g["event_id"] for g in r["ground_truth"]["events"]}
    for e in r["events"]:
        src = orig[e["event_id"]]
        # only `timestamp` may ever differ, and only for an offset campaign
        assert {k: v for k, v in e.items() if k != "timestamp"} == \
               {k: v for k, v in src.items() if k != "timestamp"}
        if e["event_id"] not in mal:
            assert e["timestamp"] == src["timestamp"], "benign events are never shifted"


def test_declared_offset_is_the_only_time_mutation(sources, spec):
    r = MC.compose(spec, sources)
    orig = {}
    for name, (ev, _gt) in sources.items():
        for line in Path(ev).read_text().splitlines():
            e = json.loads(line)
            orig.setdefault(e["event_id"], e)
    by_campaign = {g["event_id"]: g["campaign_id"] for g in r["ground_truth"]["events"]}
    for e in r["events"]:
        c = by_campaign.get(e["event_id"])
        if c is None:
            continue
        want = 45.0 if c == "B" else 0.0
        d = (datetime.fromisoformat(e["timestamp"])
             - datetime.fromisoformat(orig[e["event_id"]]["timestamp"]))
        assert d == timedelta(days=want)


def test_intra_campaign_intervals_are_preserved(sources, spec):
    """A whole-campaign translation must not distort internal structure."""
    r = MC.compose(spec, sources)
    by_c = {}
    for g in r["ground_truth"]["events"]:
        by_c.setdefault(g["campaign_id"], []).append(
            datetime.fromisoformat(g["timestamp"]))
    for c, ts in by_c.items():
        ts.sort()
        gaps = [(ts[i + 1] - ts[i]).total_seconds() for i in range(len(ts) - 1)]
        assert all(g == 3600.0 for g in gaps), f"campaign {c} intervals distorted"


def test_event_id_collision_is_an_error(sources):
    """Composing a campaign with itself must fail loudly, not silently dedupe."""
    bad = MC.CompositionSpec(
        composition_id="dup", description="", background_from="camp_a",
        campaigns=[MC.CampaignSpec("camp_a", "a", 1, "A", 0.0),
                   MC.CampaignSpec("camp_a", "a", 1, "B", 45.0)])
    with pytest.raises(MC.CompositionError):
        MC.compose(bad, sources)


# GATE 6 -------------------------------------------------------------------
def test_masking_is_deterministic():
    ids = [f"E{i}" for i in range(1000)]
    a = MC.mask_events(ids, 0.25, 42)
    b = MC.mask_events(ids, 0.25, 42)
    c = MC.mask_events(ids, 0.25, 7)
    assert a == b
    assert a != c


def test_masking_is_not_malicious_preferential():
    """Masking must never consult labels: mask rate must match in expectation."""
    ids = [f"E{i}" for i in range(4000)]
    rng = np.random.default_rng(3)
    mal = set(rng.choice(ids, 400, replace=False))
    for frac in (0.10, 0.25, 0.50):
        rates = []
        for seed in (42, 1, 7, 13, 2024):
            hidden = MC.mask_events(ids, frac, seed)
            rates.append(len(hidden & mal) / len(mal))
        assert abs(float(np.mean(rates)) - frac) < 0.03, \
            f"malicious mask rate {np.mean(rates):.3f} deviates from {frac}"


def test_masking_fraction_is_respected():
    ids = [f"E{i}" for i in range(5000)]
    for frac in (0.05, 0.10, 0.25, 0.50):
        hidden = MC.mask_events(ids, frac, 42)
        assert abs(len(hidden) / len(ids) - frac) < 0.02


# GATE 7 -------------------------------------------------------------------
def test_campaign_metrics_detect_merging_and_separation():
    campaign_of = {"a1": "A", "a2": "A", "b1": "B", "b2": "B"}
    merged = [{"member_event_ids": ["a1", "a2", "b1", "b2"], "incident_score": 1.0}]
    m = MC.campaign_metrics(merged, campaign_of)
    assert m["merged_incidents"] == 1
    assert m["campaign_separation_rate"] == 0.0

    split = [{"member_event_ids": ["a1", "a2"], "incident_score": 1.0},
             {"member_event_ids": ["b1", "b2"], "incident_score": 1.0}]
    s = MC.campaign_metrics(split, campaign_of)
    assert s["merged_incidents"] == 0
    assert s["campaign_separation_rate"] == 1.0
    assert s["campaign_recall"] == 1.0


def test_campaign_metrics_count_contamination():
    campaign_of = {"a1": "A", "a2": "A"}
    incs = [{"member_event_ids": ["a1", "a2", "x1", "x2", "x3"],
             "incident_score": 1.0}]
    m = MC.campaign_metrics(incs, campaign_of)
    assert m["contamination_benign_events"] == 3


def test_fragmentation_is_counted_per_campaign():
    campaign_of = {"a1": "A", "a2": "A", "a3": "A"}
    incs = [{"member_event_ids": ["a1"], "incident_score": 1.0},
            {"member_event_ids": ["a2"], "incident_score": 1.0},
            {"member_event_ids": ["a3"], "incident_score": 1.0}]
    m = MC.campaign_metrics(incs, campaign_of)
    assert m["per_campaign"]["A"]["fragmentation"] == 3


# GATE 8 -------------------------------------------------------------------
def test_merge_forensics_distinguishes_bridge_from_direct():
    """A benign-only bridge must be reported as such, not as a direct merge."""
    import networkx as nx

    t0 = datetime(2026, 1, 1)
    day = timedelta(days=1)
    meta = [
        {"campaigns": {"A"}, "n_events": 5, "n_malicious": 5,
         "lo": t0, "hi": t0 + day, "key_entities": {("host", "H")}},
        {"campaigns": set(), "n_events": 1, "n_malicious": 0,
         "lo": t0 + 20 * day, "hi": t0 + 20 * day, "key_entities": {("host", "H")}},
        {"campaigns": {"B"}, "n_events": 5, "n_malicious": 5,
         "lo": t0 + 45 * day, "hi": t0 + 46 * day, "key_entities": {("host", "H")}},
    ]
    g = nx.Graph([(0, 1), (1, 2)])
    ex = MF.explain_merges(meta, g)
    assert ex["n_merged_incidents"] == 1
    assert ex["any_merge_caused_by_benign_bridge"] is True
    p = ex["merged"][0]["paths"][0]
    assert p["mechanism"] == "bridged_by_benign"
    assert p["smallest_bridge_events"] == 1

    direct = nx.Graph([(0, 2)])
    ex2 = MF.explain_merges(meta, direct)
    assert ex2["any_merge_caused_by_benign_bridge"] is False
    assert ex2["merged"][0]["paths"][0]["mechanism"] == "direct"


def test_merge_forensics_reports_stage1_mixed():
    """A similarity component holding both campaigns must be named as such."""
    import networkx as nx

    t0 = datetime(2026, 1, 1)
    meta = [{"campaigns": {"A", "B"}, "n_events": 9, "n_malicious": 9,
             "lo": t0, "hi": t0 + timedelta(days=1), "key_entities": set()}]
    ex = MF.explain_merges(meta, nx.Graph([(0, 0)]))
    assert ex["n_stage1_mixed_components"] == 1
    assert "SIMILARITY COMPONENT" in ex["interpretation"]


def test_no_merge_reports_cleanly():
    import networkx as nx

    t0 = datetime(2026, 1, 1)
    meta = [{"campaigns": {"A"}, "n_events": 3, "n_malicious": 3,
             "lo": t0, "hi": t0, "key_entities": set()},
            {"campaigns": {"B"}, "n_events": 3, "n_malicious": 3,
             "lo": t0, "hi": t0, "key_entities": set()}]
    ex = MF.explain_merges(meta, nx.Graph([(0, 0), (1, 1)]))
    assert ex["n_merged_incidents"] == 0
    assert ex["any_merge_caused_by_benign_bridge"] is False
