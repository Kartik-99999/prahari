#!/usr/bin/env python3
"""PRAHARÍ scenario paths for Phase 3 graph experiments.

Mirrors `packages/evaluation/runners.py` so the graph arms read exactly the same
artifacts the frozen evaluation does. Scenario selection sets
PRAHARI_SCENARIO_YAML before any prahari import that reads it.
"""

from __future__ import annotations

import os
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[3]

DATA = Path(os.getenv("PRAHARI_DATA_ROOT", str(_REPO_ROOT / "data")))
if not (DATA / "events.jsonl").exists():
    _p = Path("/Users/kartikbhardwaj/prahari/data")
    if (_p / "events.jsonl").exists():
        DATA = _p

SCENARIO_YAML = {
    "s1": _REPO_ROOT / "packages" / "scenario" / "scenario.yaml",
    "s2": _REPO_ROOT / "packages" / "scenario" / "scenario2.yaml",
    "ot": _REPO_ROOT / "packages" / "scenario" / "ot_scenario.yaml",
}

PATHS = {
    "s1": {"events": DATA / "events.jsonl", "scores": DATA / "ueba_scores.csv",
           "features": DATA / "ueba_features.csv", "gt": DATA / "ground_truth.json"},
    "s2": {"events": DATA / "scenario2" / "events.jsonl",
           "scores": DATA / "scenario2" / "ueba_scores.csv",
           "features": DATA / "scenario2" / "ueba_features.csv",
           "gt": DATA / "scenario2" / "ground_truth.json"},
    "ot": {"events": DATA / "ot" / "events.jsonl",
           "scores": DATA / "ot" / "ueba_scores.csv",
           "features": DATA / "ot" / "ueba_features.csv",
           "gt": DATA / "ot" / "ground_truth.json"},
}

LATERAL_PORTS = {445, 3389, 5985, 5986}


def select_scenario(name: str) -> dict:
    os.environ["PRAHARI_SCENARIO_YAML"] = str(SCENARIO_YAML[name])
    return PATHS[name]


def scenario_paths(name: str) -> dict:
    return PATHS[name]


def lateral_pairs(events: list[dict], hm) -> set:
    """Event-derived lateral check — the same DB-free substitute Phase 0 uses."""
    pairs = set()
    for e in events:
        a = (e.get("actor") or {}).get("host")
        sip = (e.get("src") or {}).get("ip")
        dip = (e.get("dst") or {}).get("ip")
        dport = (e.get("dst") or {}).get("port")
        if e["activity"] == "auth":
            sh = hm.resolve_host(sip)
            if sh and a and sh != a and hm.is_internal(sip):
                pairs.add(frozenset({sh, a}))
        if e["activity"] == "network" and dport in LATERAL_PORTS:
            dh = hm.resolve_host(dip)
            if dh and a and dh != a:
                pairs.add(frozenset({a, dh}))
    return pairs
