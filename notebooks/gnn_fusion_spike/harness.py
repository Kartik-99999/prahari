#!/usr/bin/env python3
"""GNN-fusion research spike — shared harness.

Loads a PRAHARI scenario, rebuilds the event-similarity graph with the FROZEN
production code (`services.graph.fuse`), runs a pluggable *fusion scorer*, then
runs the FROZEN incident assembly (`services.graph.incidents`) and reports the
same metrics the published evaluation reports.

The point of the harness: the ONLY thing that varies between arms is the
function that turns (graph, anomaly scores) into a `fused_score`. Everything
upstream (UEBA features + anomaly_score) and downstream (TAU, incident merge,
incident scoring) is identical and frozen, so a delta is attributable to the
fusion method and nothing else.

Neo4j is NOT required: `_has_lateral` is replaced by the same event-derived
lateral check `services/graph/scenario2_eval.py` already uses, applied
identically to every arm.

Ground truth is read for SCORING ONLY, exactly as the production evaluators do.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import numpy as np
import pandas as pd

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

# Data lives in the primary checkout (gitignored, not copied into worktrees).
DATA = Path(os.getenv("PRAHARI_DATA_ROOT", str(_REPO_ROOT / "data")))
if not (DATA / "events.jsonl").exists():
    DATA = Path("/Users/kartikbhardwaj/prahari/data")

LATERAL_PORTS = {445, 3389, 5985, 5986}

SCENARIOS = {
    "s1": {
        "label": "scenario-1 APT (controlled, 21-day)",
        "events": DATA / "events.jsonl",
        "scores": DATA / "ueba_scores.csv",
        "features": DATA / "ueba_features.csv",
        "gt": DATA / "ground_truth.json",
        "yaml": _REPO_ROOT / "packages" / "scenario" / "scenario.yaml",
    },
    "s2": {
        "label": "scenario-2 insider (held-out generalization)",
        "events": DATA / "scenario2" / "events.jsonl",
        "scores": DATA / "scenario2" / "ueba_scores.csv",
        "features": DATA / "scenario2" / "ueba_features.csv",
        "gt": DATA / "scenario2" / "ground_truth.json",
        "yaml": _REPO_ROOT / "packages" / "scenario" / "scenario2.yaml",
    },
    "ot": {
        "label": "OT Modbus/SCADA (held-out)",
        "events": DATA / "ot" / "events.jsonl",
        "scores": DATA / "ot" / "ueba_scores.csv",
        "features": DATA / "ot" / "ueba_features.csv",
        "gt": DATA / "ot" / "ground_truth.json",
        "yaml": _REPO_ROOT / "packages" / "scenario" / "ot_scenario.yaml",
    },
}


def select_scenario(name: str) -> dict:
    """Set the scenario host-map env var BEFORE any prahari import that reads it."""
    cfg = SCENARIOS[name]
    os.environ["PRAHARI_SCENARIO_YAML"] = str(cfg["yaml"])
    return cfg


def _lateral_pairs(events: list[dict], hm) -> set:
    """Event-derived lateral movement pairs (replaces the Neo4j :REACHED query)."""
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


class Scenario:
    """A loaded scenario: graph, features, anomaly scores, ground truth."""

    def __init__(self, name: str):
        cfg = select_scenario(name)
        self.name = name
        self.label = cfg["label"]

        # imported AFTER PRAHARI_SCENARIO_YAML is set
        from services.graph import incidents as inc_mod
        from services.graph.fuse import (
            active_graph_kinds,
            build_similarity_graph,
            compute_idf,
            external_anchor_fraction,
            graph_entities,
            load_event_data,
        )
        from services.graph.schema import load_host_map

        self._inc_mod = inc_mod

        self.events = [
            json.loads(line)
            for line in cfg["events"].read_text().splitlines()
            if line.strip()
        ]
        hm = load_host_map()
        gt = json.loads(cfg["gt"].read_text())
        self.malicious = {e["event_id"] for e in gt["events"]}
        self.gt = gt

        # FROZEN graph construction — identical for every arm
        self.df, self.entities = load_event_data(cfg["events"], cfg["scores"])
        self.gent = graph_entities(self.entities, self.df)
        idf = compute_idf(self.gent, len(self.df))
        self.graph = build_similarity_graph(self.df, self.gent, idf)
        self.anchor_fraction = external_anchor_fraction(self.df, self.entities)
        kinds = active_graph_kinds(self.df, self.entities)
        self.fusion_mode = "insider" if "user" in kinds else "external"

        # event-derived lateral check, applied identically to all arms
        lat = _lateral_pairs(self.events, hm)
        inc_mod._has_lateral = lambda hosts: any(p <= set(hosts) for p in lat)

        # behavioural feature matrix (leak-guarded below)
        self.features = pd.read_csv(cfg["features"])

        # order everything by the graph/event order in self.df
        self.event_ids = self.df["event_id"].tolist()
        self.y = np.array([e in self.malicious for e in self.event_ids])
        self.anomaly = self.df["anomaly_score"].to_numpy(dtype=float)

    def feature_matrix(self) -> tuple[np.ndarray, list[str]]:
        """Behavioural features aligned to event order, leak-guarded.

        Uses exactly the production model-input column set (IT + any OT columns
        the feature builder emitted) and re-runs `assert_no_leakage`.
        """
        from services.ueba.features import (
            FEATURE_COLUMNS,
            OT_FEATURE_COLUMNS,
            PEER_FEATURE_COLUMNS,
            SEQ_FEATURE_COLUMNS,
            assert_no_leakage,
        )

        cols = FEATURE_COLUMNS + [
            c
            for c in OT_FEATURE_COLUMNS + SEQ_FEATURE_COLUMNS + PEER_FEATURE_COLUMNS
            if c in self.features.columns
        ]
        assert_no_leakage(cols)
        f = self.features.set_index("event_id")
        X = f.loc[self.event_ids, cols].to_numpy(dtype=float)
        return X, cols

    # ------------------------------------------------------------------
    def evaluate(self, fused_score: np.ndarray, arm: str) -> dict:
        """Run FROZEN incident assembly on a fused score and report metrics."""
        from sklearn.metrics import average_precision_score, roc_auc_score

        df = self.df.copy()
        df["fused_score"] = fused_score

        incidents = self._inc_mod.assemble(df, self.entities, self.graph)
        mal_counts = [
            len(set(i["member_event_ids"]) & self.malicious) for i in incidents
        ]
        if incidents:
            top_i = max(range(len(incidents)), key=lambda i: mal_counts[i])
            top = incidents[top_i]
        else:
            top_i, top = None, {"member_event_ids": [], "id": "-", "hosts": []}
        members = set(top["member_event_ids"])
        tp = len(members & self.malicious)
        n_mal = len(self.malicious)

        union_members: set = set()
        inc_with_mal = 0
        for i in incidents:
            m = set(i["member_event_ids"])
            if m & self.malicious:
                inc_with_mal += 1
            union_members |= m

        # fused-score separation at the event level
        roc = float(roc_auc_score(self.y, fused_score)) if self.y.any() else float("nan")
        prauc = (
            float(average_precision_score(self.y, fused_score))
            if self.y.any()
            else float("nan")
        )

        # weak-signal recovery: malicious events UEBA alone scores < 0.75 that
        # fusion lifts to >= TAU and into the top incident
        weak = [
            eid
            for eid, a in zip(self.event_ids, self.anomaly)
            if eid in self.malicious and a < 0.75
        ]
        fmap = dict(zip(self.event_ids, fused_score))
        recovered = sum(
            1 for e in weak if e in members and fmap[e] >= self._inc_mod.TAU
        )

        return {
            "arm": arm,
            "scenario": self.name,
            "n_events": len(self.df),
            "n_malicious": n_mal,
            "incidents": len(incidents),
            "top_rank": (top_i + 1) if top_i is not None else None,
            "top_recall_n": tp,
            "top_recall": tp / n_mal if n_mal else 0.0,
            "top_precision": tp / len(members) if members else 0.0,
            "top_n_events": len(members),
            "union_recall": (
                len(union_members & self.malicious) / n_mal if n_mal else 0.0
            ),
            "incidents_with_malicious": inc_with_mal,
            "fused_roc": roc,
            "fused_prauc": prauc,
            "weak_signals": len(weak),
            "weak_recovered": recovered,
        }


def baseline_fusion(sc: Scenario) -> np.ndarray:
    """FROZEN production fusion: personalized/uniform PageRank lift, rank-calibrated."""
    from services.graph.fuse import run_fusion

    fused = run_fusion(sc.graph, sc.df)
    return fused["fused_score"].to_numpy(dtype=float)


def print_table(rows: list[dict]) -> None:
    cols = [
        ("arm", 22),
        ("incidents", 10),
        ("top_recall_n", 13),
        ("top_recall", 11),
        ("top_precision", 14),
        ("union_recall", 13),
        ("fused_roc", 10),
        ("weak_recovered", 15),
    ]
    print("  " + "".join(h.rjust(w) for h, w in cols))
    print("  " + "-" * sum(w for _, w in cols))
    for r in rows:
        cells = []
        for h, w in cols:
            v = r.get(h)
            if isinstance(v, float):
                cells.append(f"{v:.3f}".rjust(w))
            else:
                cells.append(str(v).rjust(w))
        print("  " + "".join(cells))
