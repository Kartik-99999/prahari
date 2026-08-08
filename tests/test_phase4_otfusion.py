#!/usr/bin/env python3
"""SENTINEL Phase 4 — OT fusion, pruning and selection gates.

Same discipline as Phases 1-3: every gate is tested by corrupting something and
proving the gate fires.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest

from packages.research.graph import corrupt as C
from packages.research.graph import otfusion as OF
from packages.research.graph.contract import (
    GraphEdge,
    GraphNode,
    GraphSnapshot,
    TopologyLeakage,
    assert_topology_clean,
    fingerprint_graph,
)

REPO = Path(__file__).resolve().parents[1]


def toy(n: int = 80, seed: int = 0) -> GraphSnapshot:
    """Event graph with two relation families: `host` (dense) and `user` (sparse)."""
    rng = np.random.default_rng(seed)
    nodes = [GraphNode(f"e{i}", "event", i) for i in range(n)]
    edges = []
    for i in range(n):
        for j in range(i + 1, min(i + 9, n)):
            edges.append(GraphEdge(f"e{i}", f"e{j}", "host", weight=1.0 + (j - i) / 10))
    for i in range(0, n, 7):
        j = (i + 3) % n
        if i != j:
            edges.append(GraphEdge(f"e{i}", f"e{j}", "user", weight=2.0))
    X = rng.normal(size=(n, 4))
    return GraphSnapshot(graph_id="toy.ot", dataset_id="toy", nodes=nodes, edges=edges,
                         config={"pivots": ["host", "user"]},
                         feature_columns=("f0", "f1", "f2", "f3"), node_features=X)


def ids(g):
    return [n.node_id for n in g.nodes]


def anomaly(g, seed=1):
    return np.random.default_rng(seed).random(len([n for n in g.nodes]))


# ------------------------------------------------------------------ 1 + 2 + 3
def test_relation_subsets_are_deterministic():
    a, b = toy(seed=2), toy(seed=2)
    assert fingerprint_graph(C.ablate_edge_types(a, remove=("host",))).graph_sha256 == \
           fingerprint_graph(C.ablate_edge_types(b, remove=("host",))).graph_sha256


def test_host_pruning_removes_exactly_the_host_family():
    g = toy()
    pruned = C.ablate_edge_types(g, remove=("host",))
    assert {e.edge_type for e in pruned.edges} == {"user"}
    assert pruned.n_edges == sum(1 for e in g.edges if e.edge_type == "user")
    # and nothing else was touched
    assert [n.node_id for n in pruned.nodes] == ids(g)


def test_user_only_graph_contains_only_user_relations():
    g = toy()
    user_only = C.ablate_edge_types(g, remove=("host",))
    assert all(e.edge_type == "user" for e in user_only.edges)
    assert user_only.n_edges > 0


# ------------------------------------------------------------------ 4
def test_graph_fingerprint_changes_after_pruning():
    g = toy()
    assert fingerprint_graph(C.ablate_edge_types(g, remove=("host",))).graph_sha256 \
        != fingerprint_graph(g).graph_sha256


# ------------------------------------------------------------------ 5 + 6
def test_relation_preserving_rewire_preserves_relation_counts():
    from collections import Counter

    g = toy()
    r = OF.relation_preserving_rewire(g, seed=3)
    assert Counter(e.edge_type for e in r.edges) == Counter(e.edge_type for e in g.edges)
    assert r.n_edges == g.n_edges
    assert fingerprint_graph(r).edge_sha256 != fingerprint_graph(g).edge_sha256


def test_degree_preserving_rewire_preserves_degree_distribution():
    g = toy(n=120)
    r = C.degree_preserving_rewire(g, seed=4, swaps_per_edge=4)
    assert C.degree_histogram(g) == C.degree_histogram(r)
    assert r.config["swaps_performed"] > 0


def test_random_rewire_preserves_edge_count():
    g = toy()
    r = C.random_rewire(g, seed=5)
    assert abs(r.n_edges - g.n_edges) <= 0.02 * g.n_edges


# ------------------------------------------------------------------ 7
@pytest.mark.parametrize("rule", ["random", "lowest_weight", "host_first"])
@pytest.mark.parametrize("frac", [0.75, 0.5, 0.25, 0.1])
def test_sparsification_is_deterministic_and_exact(rule, frac):
    g = toy(n=100)
    a = OF.sparsify(g, keep_fraction=frac, rule=rule, seed=7)
    b = OF.sparsify(g, keep_fraction=frac, rule=rule, seed=7)
    assert fingerprint_graph(a).edge_sha256 == fingerprint_graph(b).edge_sha256
    assert a.n_edges == int(round(g.n_edges * frac))


def test_host_first_sparsification_drops_host_edges_first():
    g = toy(n=100)
    n_user = sum(1 for e in g.edges if e.edge_type == "user")
    kept = OF.sparsify(g, keep_fraction=n_user / g.n_edges, rule="host_first")
    assert all(e.edge_type == "user" for e in kept.edges), \
        "host_first must retain non-host edges before any host edge"


def test_unknown_sparsification_rule_raises():
    with pytest.raises(KeyError):
        OF.sparsify(toy(), keep_fraction=0.5, rule="nope")


# ------------------------------------------------------------------ 9
def test_label_derived_relation_injection_fails():
    g = toy()
    g.edges = [*g.edges, GraphEdge("e0", "e1", "SAME_ATTACK_STAGE")]
    with pytest.raises(TopologyLeakage):
        assert_topology_clean(g)


def test_label_derived_pivot_in_config_fails():
    g = toy()
    g.config = {**g.config, "pivots": ["host", "gt_malicious"]}
    with pytest.raises(TopologyLeakage):
        assert_topology_clean(g)


# ------------------------------------------------------------------ 10
@pytest.mark.parametrize("name", sorted(OF.NON_ML_FUSIONS))
def test_non_ml_fusion_is_deterministic(name):
    g = toy()
    a = anomaly(g)
    f1 = OF.NON_ML_FUSIONS[name](g, a, ids(g))
    f2 = OF.NON_ML_FUSIONS[name](g, a, ids(g))
    assert np.allclose(f1, f2), f"{name} is not deterministic"
    assert f1.min() >= 0.0 and f1.max() <= 1.0


def test_non_ml_fusion_responds_to_topology():
    """A fusion that ignores the graph would be useless as a baseline."""
    g = toy()
    a = anomaly(g)
    full = OF.neighbour_mean(g, a, ids(g), blend=0.5)
    pruned = OF.neighbour_mean(C.ablate_edge_types(g, remove=("host",)), a, ids(g), blend=0.5)
    assert not np.allclose(full, pruned)


def test_isolated_nodes_fall_back_to_own_score():
    """No edges must not mean 'score zero' — that would punish isolation."""
    nodes = [GraphNode(f"e{i}", "event", i) for i in range(4)]
    g = GraphSnapshot(graph_id="iso", dataset_id="t", nodes=nodes,
                      edges=[GraphEdge("e0", "e1", "user")],
                      config={}, feature_columns=("f",),
                      node_features=np.zeros((4, 1)))
    a = np.array([0.1, 0.2, 0.9, 0.3])
    out = OF.neighbour_mean(g, a, ids(g), blend=0.5)
    # e2 is isolated but has the highest raw anomaly: it must still rank top
    assert int(np.argmax(out)) == 2


# ------------------------------------------------------------------ 11
def test_same_gcn_config_and_seed_is_reproducible():
    from packages.research.graph.build import to_sparse_adjacency
    from packages.research.graph.gcn import GCNConfig, GCNTrainConfig, train_and_score

    g = toy()
    A = to_sparse_adjacency(g)
    cfg = GCNConfig(n_features=g.node_features.shape[1], hidden=8, latent=4)
    a = train_and_score(g.node_features, A, cfg, GCNTrainConfig(epochs=20, seed=11))
    b = train_and_score(g.node_features, A, cfg, GCNTrainConfig(epochs=20, seed=11))
    assert np.allclose(a["error"], b["error"], atol=1e-6)


# ------------------------------------------------------------------ 8
def test_selection_candidates_do_not_reference_the_frozen_scenario():
    """Graph selection must be defined over dev scenarios only."""
    src = (REPO / "scripts" / "phase4_experiment.py").read_text()
    i = src.index("def cmd_select")
    j = src.index("def cmd_motifs")
    body = src[i:j]
    assert 'ot_context("frozen")' in body, "selection must still evaluate the frozen set once"
    assert body.count('ot_context("frozen")') == 1, \
        "the frozen scenario must be touched exactly once, after selection"
    assert "DEV_SEEDS" in body, "selection must iterate the dev scenarios"


def test_dev_scenarios_are_disjoint_from_the_frozen_scenario():
    import json

    base = Path("/Users/kartikbhardwaj/prahari/data")
    frozen = base / "ot" / "events.jsonl"
    if not frozen.exists():
        pytest.skip("OT artifacts absent")
    fz = {json.loads(x)["event_id"] for x in frozen.read_text().splitlines() if x.strip()}
    for seed in (4242, 777, 31337):
        p = base / f"ot_dev{seed}" / "events.jsonl"
        if not p.exists():
            pytest.skip(f"dev scenario {seed} absent")
        dev = {json.loads(x)["event_id"] for x in p.read_text().splitlines() if x.strip()}
        assert not (dev & fz), f"dev seed {seed} shares events with the frozen scenario"


# ------------------------------------------------------------------ 12 + 13
def test_frozen_constants_untouched():
    from services.graph import fuse
    from services.graph import incidents as inc

    assert inc.TAU == 0.90
    assert fuse.PR_ALPHA == 0.85
    assert fuse.DECAY_TAU_HOURS == 24.0
    assert fuse.GRAPH_KINDS == frozenset({"host", "process", "file", "extip"})


def test_phase4_did_not_touch_services_or_add_torch_there():
    hits = [str(p.relative_to(REPO)) for p in (REPO / "services").rglob("*.py")
            if "packages.research" in p.read_text() or "import torch" in p.read_text()]
    assert not hits, hits


def test_freeze_baseline_still_green():
    r = subprocess.run(
        [sys.executable, "scripts/freeze_baseline.py", "--only", "ot_detection",
         "--out", "/tmp/p4_freeze.json"],
        cwd=REPO, capture_output=True, text=True,
    )
    assert r.returncode == 0, r.stdout + r.stderr


def test_phase1_fingerprints_unchanged():
    from packages.datasets.contract import DatasetStatus
    from packages.datasets.fingerprint import compare_fingerprints, fingerprint_dataset
    from packages.datasets.registry import build_registry, load_lock

    lock = load_lock()
    if not lock:
        pytest.skip("no lock")
    for did, ad in build_registry().items():
        if not ad.available():
            continue
        status, why = compare_fingerprints(lock[did], fingerprint_dataset(ad.build()).to_dict())
        assert status == DatasetStatus.AVAILABLE_MATCHED.value, f"{did}: {why}"


def test_asset_pivot_is_not_fabricated():
    """The PLC pivot must appear only where a Modbus destination really exists."""
    class HM:
        def is_internal(self, ip):
            return str(ip).startswith("172.16.")

    events = [
        {"event_id": "a", "dst": {"ip": "172.16.20.101", "port": 502}},
        {"event_id": "b", "dst": {"ip": "172.16.20.101", "port": 443}},
        {"event_id": "c", "dst": {}},
        {"event_id": "d", "dst": {"ip": "8.8.8.8", "port": 502}},
    ]
    ent = {k: set() for k in ("a", "b", "c", "d")}
    out = OF.asset_entities(events, ent, HM())
    assert ("plc", "172.16.20.101") in out["a"]
    assert not out["b"] and not out["c"] and not out["d"], \
        "a PLC pivot must not be invented for non-Modbus or external destinations"
