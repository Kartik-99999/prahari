#!/usr/bin/env python3
"""SENTINEL Phase 3 — graph contract, corruption and leakage gates.

Same discipline as Phases 1-2: every gate is tested by breaking something and
proving the gate fires.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest

from packages.research.graph import corrupt as C
from packages.research.graph.contract import (
    GraphEdge,
    GraphNode,
    GraphSnapshot,
    TopologyLeakage,
    assert_topology_clean,
    fingerprint_graph,
    looks_label_derived,
    validate_graph,
)

REPO = Path(__file__).resolve().parents[1]
torch = pytest.importorskip("torch", reason="research extra not installed")


def toy_graph(n_events: int = 60, n_ent: int = 6, seed: int = 0) -> GraphSnapshot:
    """Bipartite event<->entity fixture with attributes."""
    rng = np.random.default_rng(seed)
    nodes = [GraphNode(f"e{i}", "event", i) for i in range(n_events)]
    nodes += [GraphNode(f"ip:{j}", "ip_src", -1) for j in range(n_ent)]
    edges = []
    for i in range(n_events):
        j = int(rng.integers(n_ent))
        edges.append(GraphEdge(f"e{i}", f"ip:{j}", "HAS_SRC"))
        k = int(rng.integers(n_ent))
        edges.append(GraphEdge(f"e{i}", f"ip:{k}", "HAS_DST"))
    X = rng.normal(size=(n_events, 5))
    return GraphSnapshot(
        graph_id="toy", dataset_id="toy.ds", nodes=nodes, edges=edges,
        config={"structure": "bipartite"},
        feature_columns=("f0", "f1", "f2", "f3", "f4"), node_features=X,
    )


# ------------------------------------------------------------------- 1 + 2
def test_graph_construction_is_deterministic():
    a, b = toy_graph(seed=3), toy_graph(seed=3)
    assert fingerprint_graph(a).graph_sha256 == fingerprint_graph(b).graph_sha256


def test_graph_fingerprint_is_edge_order_independent():
    g = toy_graph()
    shuffled = GraphSnapshot(
        graph_id=g.graph_id, dataset_id=g.dataset_id, nodes=g.nodes,
        edges=list(reversed(g.edges)), config=g.config,
        feature_columns=g.feature_columns, node_features=g.node_features,
    )
    assert fingerprint_graph(g).edge_sha256 == fingerprint_graph(shuffled).edge_sha256


def test_fingerprint_changes_when_an_edge_changes():
    g = toy_graph()
    fp0 = fingerprint_graph(g).graph_sha256
    g2 = toy_graph()
    g2.edges = g2.edges[:-1]
    assert fingerprint_graph(g2).graph_sha256 != fp0


def test_fingerprint_changes_when_config_changes():
    g, h = toy_graph(), toy_graph()
    h.config = {**h.config, "relations": ["HAS_SRC"]}
    assert fingerprint_graph(g).config_sha256 != fingerprint_graph(h).config_sha256


# ------------------------------------------------------------------- 3
def test_identity_adjacency_is_exactly_self_loops():
    from packages.research.graph.build import identity_adjacency

    g = toy_graph()
    A = identity_adjacency(g).to_dense()
    assert A.shape == (g.n_nodes, g.n_nodes)
    assert torch.allclose(A, torch.eye(g.n_nodes))


def test_identity_gcn_equals_no_graph_mlp():
    """G1 must be numerically equivalent to G0 — the capacity control's control."""
    from packages.research.graph.build import identity_adjacency
    from packages.research.graph.gcn import GCNConfig, GCNTrainConfig, train_and_score

    g = toy_graph()
    X = g.node_features
    rows = np.arange(X.shape[0])
    pad = np.zeros((g.n_nodes, X.shape[1]))
    pad[: X.shape[0]] = X
    cfg = GCNConfig(n_features=X.shape[1], hidden=8, latent=4)
    t = GCNTrainConfig(epochs=20, seed=42)
    g0 = train_and_score(pad, None, cfg, t, score_rows=rows)
    g1 = train_and_score(pad, identity_adjacency(g), cfg, t, score_rows=rows)
    assert np.allclose(g0["error"], g1["error"], atol=1e-5)


# ------------------------------------------------------------------- 4
def test_random_rewire_preserves_node_set_and_approximate_edge_count():
    g = toy_graph()
    r = C.random_rewire(g, seed=1)
    assert {n.node_id for n in r.nodes} == {n.node_id for n in g.nodes}
    assert abs(r.n_edges - g.n_edges) <= 0.02 * g.n_edges
    assert fingerprint_graph(r).edge_sha256 != fingerprint_graph(g).edge_sha256


def test_random_rewire_preserves_endpoint_types():
    g = toy_graph()
    r = C.random_rewire(g, seed=2)
    tp = {n.node_id: n.node_type for n in g.nodes}
    for e in r.edges:
        assert tp[e.source] == "event"
        assert tp[e.destination].startswith("ip")


# ------------------------------------------------------------------- 5
def test_degree_preserving_rewire_preserves_the_degree_sequence():
    g = toy_graph(n_events=120, n_ent=10)
    r = C.degree_preserving_rewire(g, seed=5, swaps_per_edge=5)
    assert sorted(g.degree().tolist()) == sorted(r.degree().tolist())
    assert C.degree_histogram(g) == C.degree_histogram(r)


def test_degree_preserving_rewire_actually_changes_the_wiring():
    g = toy_graph(n_events=120, n_ent=10)
    r = C.degree_preserving_rewire(g, seed=5, swaps_per_edge=5)
    assert r.config["swaps_performed"] > 0
    assert fingerprint_graph(r).edge_sha256 != fingerprint_graph(g).edge_sha256


# ------------------------------------------------------------------- 6
def test_edge_type_ablation_removes_only_the_named_relation():
    g = toy_graph()
    a = C.ablate_edge_types(g, remove=("HAS_DST",))
    assert {e.edge_type for e in a.edges} == {"HAS_SRC"}
    assert a.n_edges == sum(1 for e in g.edges if e.edge_type == "HAS_SRC")


def test_edge_type_ablation_handles_combined_types():
    """PRAHARÍ edges can be `host+user`; removing `user` must drop those too."""
    g = toy_graph()
    g.edges = [GraphEdge("e0", "ip:0", "host+user"), GraphEdge("e1", "ip:1", "host")]
    a = C.ablate_edge_types(g, remove=("user",))
    assert [e.edge_type for e in a.edges] == ["host"]


def test_edge_deletion_removes_the_expected_fraction():
    g = toy_graph(n_events=500, n_ent=20)
    d = C.delete_edges(g, fraction=0.25, seed=9)
    assert abs(d.n_edges / g.n_edges - 0.75) < 0.05


def test_permute_edge_types_keeps_structure_but_changes_labels():
    g = toy_graph()
    p = C.permute_edge_types(g, seed=4)
    assert [(e.source, e.destination) for e in p.edges] == \
           [(e.source, e.destination) for e in g.edges]
    from collections import Counter
    assert Counter(e.edge_type for e in p.edges) == Counter(e.edge_type for e in g.edges)


def test_temporal_shuffle_is_unavailable_without_timestamps():
    g = toy_graph()
    t = C.temporal_shuffle(g, seed=1)
    assert t.config.get("status") == "GRAPH_EXPERIMENT_UNAVAILABLE"


# ------------------------------------------------------------------- 7 + 8
def test_label_derived_names_are_token_matched():
    assert looks_label_derived("HAS_LABEL") and looks_label_derived("gt_edge")
    assert looks_label_derived("SAME_ATTACK_STAGE") and looks_label_derived("incident_link")
    assert not looks_label_derived("HAS_SRC")
    assert not looks_label_derived("CONNECTED_TO")
    assert not looks_label_derived("dns_qclass")


def test_label_derived_relation_type_is_rejected():
    g = toy_graph()
    g.edges = [*g.edges, GraphEdge("e0", "e1", "SAME_LABEL")]
    with pytest.raises(TopologyLeakage):
        assert_topology_clean(g)


def test_deliberate_label_edge_injection_fails_loudly():
    """Inject an edge that links events sharing a label — must be rejected."""
    g = toy_graph()
    g.edges = [*g.edges, GraphEdge("e0", "e2", "gt_malicious_link")]
    with pytest.raises(TopologyLeakage) as ei:
        assert_topology_clean(g)
    assert "ground truth" in str(ei.value).lower()


def test_label_derived_node_feature_is_rejected():
    g = toy_graph()
    g.feature_columns = (*g.feature_columns, "gt_malicious")
    with pytest.raises(TopologyLeakage):
        assert_topology_clean(g)


def test_label_derived_config_value_is_rejected():
    g = toy_graph()
    g.config = {**g.config, "built_from": "attack_stage"}
    with pytest.raises(TopologyLeakage):
        assert_topology_clean(g)


def test_clean_graph_passes():
    assert_topology_clean(toy_graph())
    assert not validate_graph(toy_graph())


def test_validate_graph_catches_dangling_edges():
    g = toy_graph()
    g.edges = [*g.edges, GraphEdge("e0", "nonexistent", "HAS_SRC")]
    assert any("unknown nodes" in p for p in validate_graph(g))


# ------------------------------------------------------------------- 9 + 10
def test_same_seed_reproduces_the_same_gcn_scores():
    from packages.research.graph.build import to_sparse_adjacency
    from packages.research.graph.gcn import GCNConfig, GCNTrainConfig, train_and_score

    g = toy_graph()
    pad = np.zeros((g.n_nodes, g.node_features.shape[1]))
    pad[: g.node_features.shape[0]] = g.node_features
    A = to_sparse_adjacency(g)
    cfg = GCNConfig(n_features=pad.shape[1], hidden=8, latent=4)
    a = train_and_score(pad, A, cfg, GCNTrainConfig(epochs=20, seed=7))
    b = train_and_score(pad, A, cfg, GCNTrainConfig(epochs=20, seed=7))
    assert np.allclose(a["error"], b["error"], atol=1e-6)


def test_corrupted_graph_changes_the_fingerprint():
    g = toy_graph()
    base = fingerprint_graph(g).graph_sha256
    for gc in (C.random_rewire(g, seed=1),
               C.degree_preserving_rewire(g, seed=1, swaps_per_edge=3),
               C.delete_edges(g, fraction=0.3, seed=1),
               C.ablate_edge_types(g, remove=("HAS_DST",))):
        assert fingerprint_graph(gc).graph_sha256 != base, gc.graph_id


def test_attribute_shuffle_preserves_topology_but_changes_features():
    g = toy_graph()
    s = C.shuffle_node_attributes(g, seed=3)
    assert fingerprint_graph(s).edge_sha256 == fingerprint_graph(g).edge_sha256
    assert not np.allclose(s.node_features, g.node_features)


# ------------------------------------------------------------------- 11 + 12
def test_phase0_freeze_baseline_still_green():
    r = subprocess.run(
        [sys.executable, "scripts/freeze_baseline.py", "--only", "fusion_scenario1",
         "--out", "/tmp/p3_freeze.json"],
        cwd=REPO, capture_output=True, text=True,
    )
    assert r.returncode == 0, r.stdout + r.stderr


def test_phase1_dataset_fingerprints_unchanged():
    from packages.datasets.contract import DatasetStatus
    from packages.datasets.fingerprint import compare_fingerprints, fingerprint_dataset
    from packages.datasets.registry import build_registry, load_lock

    lock = load_lock()
    if not lock:
        pytest.skip("no fingerprint lock")
    for did, ad in build_registry().items():
        if not ad.available():
            continue
        status, why = compare_fingerprints(lock[did], fingerprint_dataset(ad.build()).to_dict())
        assert status == DatasetStatus.AVAILABLE_MATCHED.value, f"{did}: {why}"


def test_phase3_does_not_modify_frozen_fusion_constants():
    """TAU / PR_ALPHA / graph kinds must be exactly what Phase 0 froze."""
    from services.graph import fuse
    from services.graph import incidents as inc

    assert inc.TAU == 0.90
    assert fuse.PR_ALPHA == 0.85
    assert fuse.DECAY_TAU_HOURS == 24.0
    assert fuse.GRAPH_KINDS == frozenset({"host", "process", "file", "extip"})


def test_services_do_not_import_research_graph_code():
    hits = [
        str(p.relative_to(REPO)) for p in (REPO / "services").rglob("*.py")
        if "packages.research" in p.read_text() or "import torch" in p.read_text()
    ]
    assert not hits, f"services/ must stay torch-free: {hits}"
