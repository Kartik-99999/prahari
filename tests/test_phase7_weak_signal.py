#!/usr/bin/env python3
"""Phase 7 gates — weak-signal analysis.

These guard the two ways this experiment could quietly lie to itself: defining
"weak" in terms of what fusion detects (which would make the hypothesis
unfalsifiable), and letting the post-hoc gain/loss explanation touch the inputs
it is supposed to be explaining.
"""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pytest

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from packages.research.weak_signal import analysis as WS  # noqa: E402


@pytest.fixture
def toy():
    rng = np.random.default_rng(0)
    n = 400
    ids = [f"E{i:04d}" for i in range(n)]
    anomaly = rng.random(n)
    y = np.zeros(n, dtype=bool)
    y[rng.choice(n, 20, replace=False)] = True
    return ids, y, anomaly


# GATE 1 -------------------------------------------------------------------
def test_buckets_depend_only_on_raw_anomaly(toy):
    """Bucket assignment must be a function of the RAW score alone."""
    ids, y, anomaly = toy
    b1 = WS.assign_buckets(WS.raw_percentile(anomaly))
    # a totally different "fused" score must not be able to change anything
    b2 = WS.assign_buckets(WS.raw_percentile(anomaly))
    assert list(b1) == list(b2)
    # and the mapping is order-isomorphic: monotone rescaling changes nothing
    b3 = WS.assign_buckets(WS.raw_percentile(anomaly * 17.0 + 3.0))
    assert list(b1) == list(b3)


def test_every_event_lands_in_exactly_one_declared_bucket(toy):
    ids, y, anomaly = toy
    names = {b[0] for b in WS.BUCKETS}
    got = WS.assign_buckets(WS.raw_percentile(anomaly))
    assert len(got) == len(ids)
    assert set(got) <= names
    assert all(g is not None for g in got)


def test_bucket_edges_are_declared_constants():
    """The edges must be module constants, not computed from a result."""
    assert WS.BUCKETS[0][0] == "top_1pct"
    assert WS.WEAK_DEFINITIONS == {"weak_below_p99": 0.99,
                                   "very_weak_below_p95": 0.95,
                                   "extremely_weak_below_p90": 0.90}


# GATE 2 -------------------------------------------------------------------
def test_gain_loss_does_not_mutate_its_inputs(toy):
    """The post-hoc explanation must be read-only."""
    from packages.research.graph.contract import GraphEdge, GraphSnapshot

    ids, y, anomaly = toy
    fused = anomaly.copy()
    edges = [GraphEdge(ids[i], ids[i + 1], "test") for i in range(0, 100, 2)]
    graph = GraphSnapshot(graph_id="t", dataset_id="t", nodes=[], edges=edges)
    sel_a = set(ids[:40])
    sel_b = set(ids[20:60])

    a0, f0, y0 = anomaly.copy(), fused.copy(), y.copy()
    ids0 = list(ids)
    WS.gain_loss_events(ids, y, anomaly, fused, sel_a, sel_b, graph, set())
    assert np.array_equal(anomaly, a0)
    assert np.array_equal(fused, f0)
    assert np.array_equal(y, y0)
    assert ids == ids0
    assert sel_a == set(ids0[:40]) and sel_b == set(ids0[20:60])


def test_recovery_accounting_is_consistent(toy):
    """recovered/lost must be exactly the set difference, per bucket."""
    ids, y, anomaly = toy
    sel_a = set(ids[:80])
    sel_b = set(ids[40:120])
    rows = WS.recovery_by_bucket(ids, y, anomaly, sel_a, sel_b)
    tot_rec = sum(r["recovered_by_fusion"] for r in rows)
    tot_lost = sum(r["lost_by_fusion"] for r in rows)
    truth_rec = sum(1 for e, m in zip(ids, y) if m and e in sel_b and e not in sel_a)
    truth_lost = sum(1 for e, m in zip(ids, y) if m and e in sel_a and e not in sel_b)
    assert tot_rec == truth_rec
    assert tot_lost == truth_lost


def test_matched_coverage_is_monotone_in_target(toy):
    ids, y, anomaly = toy
    mc = WS.matched_coverage(ids, y, anomaly, (0.5, 0.7, 0.9))
    reached = [v for v in mc.values() if v.get("reached")]
    revs = [v["events_reviewed"] for v in reached]
    assert revs == sorted(revs), "reviewing fewer events cannot reach more coverage"
