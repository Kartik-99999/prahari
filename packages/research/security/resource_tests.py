#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 15 — resource and graph-density measurement.

WHAT THIS DOES AND DOES NOT CLAIM
---------------------------------
It measures runtime, memory and graph growth for increasing event counts on THIS
machine, and reports the largest size actually completed. It makes no scalability
claim: a laptop measurement is not a production capacity statement, and any size
not attempted is recorded as PERFORMANCE_TEST_UNAVAILABLE rather than
extrapolated.

WHY DENSITY IS THE INTERESTING AXIS
-----------------------------------
Stage 1 pairs every event against every other event that shares an entity inside
the 48h window, so edges grow QUADRATICALLY in the number of events sharing one
entity. `MAX_ENTITY_EVENTS` caps that per entity, but nothing caps the number of
distinct entities — so an adversary choosing entity values controls the shape of
the growth curve, which is exactly what a density attack exploits.
"""

from __future__ import annotations

import gc
import time
import tracemalloc
from datetime import datetime, timedelta

from packages.research.corpus.schema import Entity, EntityType, IREvent
from packages.research.corpus.validation import Corpus

T0 = datetime(2026, 1, 1)

UNAVAILABLE = "PERFORMANCE_TEST_UNAVAILABLE"


def synthetic_load(n_events: int, n_hosts: int, spread_hours: float,
                   provenance) -> Corpus:
    """A load corpus with declared density.

    `n_hosts` controls how many events share an entity: fewer hosts means denser
    pairing, which is the adversary's lever.
    """
    step = timedelta(hours=spread_hours / max(1, n_events))
    events = []
    for i in range(n_events):
        host = f"H{i % max(1, n_hosts)}"
        events.append(IREvent.build(
            f"L{i:07d}", T0 + step * i, "logon", actor=f"u{i % 50}",
            entities=(Entity(host, EntityType.HOST, source="load",
                             provenance="resource_test"),),
            provenance="resource_test"))
    return Corpus(f"load_{n_events}_{n_hosts}", tuple(events), provenance)


def measure(corpus, arm, timeout_s: float = 120.0) -> dict:
    """Run one assembly and record cost. Returns a dict, never raises."""
    from packages.research.evaluation import harness as H

    gc.collect()
    tracemalloc.start()
    t0 = time.perf_counter()
    try:
        run = H.run_arm(corpus, arm)
        elapsed = time.perf_counter() - t0
        _cur, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        n = len(corpus.events)
        return {
            "events": n, "arm": arm.name, "completed": True,
            "runtime_s": round(elapsed, 4),
            "peak_memory_mb": round(peak / 1_048_576, 3),
            "edges": len(run["op1_edges"]),
            "suppressed_edges": len(run["op1_suppressed"]),
            "op2_components": len(run["op2_components"]),
            "incidents": len(run["incidents"]),
            "events_per_sec": round(n / elapsed, 1) if elapsed > 0 else None,
            "edges_per_event": round(len(run["op1_edges"]) / max(1, n), 3),
            "exceeded_timeout": elapsed > timeout_s,
        }
    except MemoryError as exc:
        tracemalloc.stop()
        return {"events": len(corpus.events), "arm": arm.name, "completed": False,
                "status": UNAVAILABLE, "reason": f"MemoryError: {str(exc)[:80]}"}
    except Exception as exc:                                  # noqa: BLE001
        tracemalloc.stop()
        return {"events": len(corpus.events), "arm": arm.name, "completed": False,
                "status": UNAVAILABLE,
                "reason": f"{type(exc).__name__}: {str(exc)[:80]}"}


def growth_analysis(samples) -> dict:
    """Empirical growth exponent, with its own uncertainty stated.

    A least-squares fit of log(edges) against log(events). An exponent near 2
    means quadratic pairing dominates; near 1 means the entity spread is keeping
    the graph sparse. Reported as a MEASUREMENT over the sizes actually run, not
    as an asymptotic claim.
    """
    import math

    done = [s for s in samples if s.get("completed")]
    if len(done) < 2:
        return {"exponent": None, "note": "too few completed samples to fit"}
    xs = [math.log(s["events"]) for s in done]
    ys = [math.log(max(1, s["edges"])) for s in done]
    n = len(xs)
    mx, my = sum(xs) / n, sum(ys) / n
    denom = sum((x - mx) ** 2 for x in xs)
    if denom == 0:
        return {"exponent": None, "note": "no variation in event count"}
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / denom
    return {
        "exponent": round(slope, 3),
        "interpretation": ("edges grow roughly quadratically in events"
                           if slope >= 1.7 else
                           "edges grow roughly linearly in events" if slope <= 1.3
                           else "edges grow between linear and quadratic"),
        "fitted_over": [s["events"] for s in done],
        "caveat": ("measured on the sizes actually executed here; not an "
                   "asymptotic or production-capacity claim"),
    }


def tested_maximum(samples) -> dict:
    done = [s for s in samples if s.get("completed")]
    unavailable = [s for s in samples if not s.get("completed")]
    return {
        "max_events_completed": max((s["events"] for s in done), default=0),
        "sizes_completed": sorted({s["events"] for s in done}),
        "sizes_unavailable": sorted({s["events"] for s in unavailable}),
        "statement": ("this is the largest size EXECUTED in this environment; "
                      "no production scalability is claimed from it"),
    }
