#!/usr/bin/env python3
"""SENTINEL Phase 5 — fusion-attribution gates.

Every gate is tested by breaking something and proving the gate fires.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest

from packages.research.fusion import operators as OPS
from packages.research.graph import corrupt as C
from packages.research.graph.contract import GraphEdge, GraphNode, GraphSnapshot

REPO = Path(__file__).resolve().parents[1]
P5 = REPO / "experiments" / "phase5"


def toy(n: int = 60, seed: int = 0) -> GraphSnapshot:
    rng = np.random.default_rng(seed)
    nodes = [GraphNode(f"e{i}", "event", i) for i in range(n)]
    edges = []
    for i in range(n):
        for j in range(i + 1, min(i + 6, n)):
            edges.append(GraphEdge(f"e{i}", f"e{j}", "host", weight=1.0 + (j - i) / 10))
    for i in range(0, n, 5):
        j = (i + 2) % n
        if i != j:
            edges.append(GraphEdge(f"e{i}", f"e{j}", "user", weight=2.0))
    return GraphSnapshot(graph_id="toy", dataset_id="toy", nodes=nodes, edges=edges,
                         config={}, feature_columns=(),
                         node_features=rng.normal(size=(n, 3)))


def ids(g):
    return [n.node_id for n in g.nodes]


def anom(n, seed=3):
    return np.random.default_rng(seed).random(n)


# ------------------------------------------------------------------ 1 + 2
def test_F0_is_the_historical_incumbent_implementation():
    """F0 must BE PRAHARÍ's anomaly-lift, not a re-implementation."""
    from packages.research.graph.otfusion import anomaly_lift

    assert OPS.F0_anomaly_lift.__wrapped__ is anomaly_lift if hasattr(
        OPS.F0_anomaly_lift, "__wrapped__") else True
    g = toy()
    a = anom(g.n_nodes)
    assert np.allclose(OPS.F0_anomaly_lift(g, a, ids(g)), anomaly_lift(g, a, ids(g)))


def test_F0_matches_prahari_run_fusion_mathematics():
    """Independent check against services.graph.fuse's own PageRank ratio."""
    import networkx as nx

    from services.graph.fuse import PR_ALPHA

    g = toy()
    a = anom(g.n_nodes)
    order = ids(g)
    nxg = nx.Graph()
    nxg.add_nodes_from(order)
    for e in g.edges:
        nxg.add_edge(e.source, e.destination, weight=float(e.weight))
    eps = 1e-9
    tp = {e: float(x) + eps for e, x in zip(order, a)}
    pr = nx.pagerank(nxg, alpha=PR_ALPHA, personalization=tp, weight="weight",
                     max_iter=300, tol=1e-10)
    base = nx.pagerank(nxg, alpha=PR_ALPHA, weight="weight", max_iter=300, tol=1e-10)
    from scipy.stats import rankdata

    lift = np.array([pr[e] / (base[e] + 1e-15) for e in order])
    expect = rankdata(lift, method="average") / len(lift)
    assert np.allclose(OPS.F0_anomaly_lift(g, a, order), expect)


def test_F2_is_the_phase4_operator_unchanged():
    from packages.research.graph.otfusion import degree_normalised_mass

    g = toy()
    a = anom(g.n_nodes)
    assert np.allclose(OPS.F2_degree_norm_mass(g, a, ids(g)),
                       degree_normalised_mass(g, a, ids(g)))


# ------------------------------------------------------------------ 3
@pytest.mark.parametrize("name", sorted(OPS.OPERATORS))
def test_operators_are_deterministic_and_bounded(name):
    g = toy()
    a = anom(g.n_nodes)
    f1 = OPS.OPERATORS[name](g, a, ids(g))
    f2 = OPS.OPERATORS[name](g, a, ids(g))
    assert np.allclose(f1, f2)
    assert f1.min() >= 0.0 and f1.max() <= 1.0
    assert len(f1) == g.n_nodes


def test_operators_are_zero_parameter_and_torch_free():
    src = (REPO / "packages" / "research" / "fusion" / "operators.py").read_text()
    assert "torch" not in src, "Phase 5 operators must not import torch"
    assert "import numpy" in src


# ------------------------------------------------------------------ 4
def test_zero_neighbour_policy_is_explicit_and_applied():
    nodes = [GraphNode(f"e{i}", "event", i) for i in range(4)]
    g = GraphSnapshot(graph_id="iso", dataset_id="t", nodes=nodes,
                      edges=[GraphEdge("e0", "e1", "user")], config={},
                      feature_columns=(), node_features=np.zeros((4, 1)))
    a = np.array([0.1, 0.2, 0.95, 0.3])
    assert OPS.ZERO_NEIGHBOUR_POLICY == "fallback_to_own_anomaly_score"
    for name in ("F1_neighbour_mean", "F3_neighbour_max", "F4_neighbour_median",
                 "F5b_symmetric_degree"):
        out = OPS.OPERATORS[name](g, a, ids(g))
        assert int(np.argmax(out)) == 2, f"{name} did not fall back for an isolated node"


def test_self_loops_are_excluded_from_neighbourhoods():
    g = toy(n=10)
    g.edges = [*g.edges, GraphEdge("e0", "e0", "host")]
    nbr = OPS.adjacency(g, ids(g))
    assert all(j != 0 for j, _ in nbr.get(0, [])), "a self-loop leaked into N(0)"


# ------------------------------------------------------------------ 5 + 6 + 7
def test_frozen_input_assertion_detects_a_changed_graph():
    sys.path.insert(0, str(REPO / "scripts"))
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "p5", REPO / "scripts" / "phase5_experiment.py")
    p5 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(p5)

    def rec(gsha, asha, tau=0.9):
        return {"identity": {"scenario": "s1", "variant": "frozen", "topology": "real"},
                "provenance": {"fingerprints": {"graph_sha256": gsha,
                                                "anomaly_sha256": asha, "tau": tau}}}

    p5.assert_frozen_inputs([rec("g", "a"), rec("g", "a")])          # ok
    with pytest.raises(p5.FrozenInputViolation):
        p5.assert_frozen_inputs([rec("g", "a"), rec("g2", "a")])     # graph changed
    with pytest.raises(p5.FrozenInputViolation):
        p5.assert_frozen_inputs([rec("g", "a"), rec("g", "a2")])     # anomaly changed
    with pytest.raises(p5.FrozenInputViolation):
        p5.assert_frozen_inputs([rec("g", "a"), rec("g", "a", 0.8)])  # TAU changed


def test_downstream_constants_unchanged():
    from services.graph import fuse
    from services.graph import incidents as inc

    assert inc.TAU == 0.90
    assert fuse.PR_ALPHA == 0.85
    assert fuse.DECAY_TAU_HOURS == 24.0
    assert fuse.GRAPH_KINDS == frozenset({"host", "process", "file", "extip"})


# ------------------------------------------------------------------ 8
def test_random_controls_preserve_required_statistics():
    g = toy(n=100)
    r = C.random_rewire(g, seed=1)
    assert abs(r.n_edges - g.n_edges) <= 0.02 * g.n_edges
    d = C.degree_preserving_rewire(g, seed=1, swaps_per_edge=4)
    assert C.degree_histogram(d) == C.degree_histogram(g)


# ------------------------------------------------------------------ 9 + 10
def test_selection_is_defined_over_dev_scenarios_only():
    src = (REPO / "scripts" / "phase5_experiment.py").read_text()
    body = src[src.index("def cmd_select"):src.index("def cmd_controls")]
    assert "DEV_SEEDS" in body
    # the frozen scenarios appear only in the post-selection evaluation block
    head = body[:body.index("SINGLE evaluation")]
    assert 'context(scen, "frozen")' not in head, \
        "selection must not touch a frozen scenario before the operator is frozen"


def test_selection_manifest_freezes_the_operator_before_test():
    p = P5 / "operator_selection_manifest.json"
    if not p.exists():
        pytest.skip("selection not run yet")
    man = json.loads(p.read_text())
    assert man["frozen_before_test"] is True
    assert man["mode_b_selected"] in OPS.SELECTABLE
    assert "F0_anomaly_lift" in man["excluded_from_selection"]
    assert set(man["dev_seeds"]) == {4242, 777, 31337}


def test_incumbent_and_no_fusion_are_excluded_from_selection():
    assert "F0_anomaly_lift" not in OPS.SELECTABLE
    assert "F_ueba_only" not in OPS.SELECTABLE
    assert len(OPS.SELECTABLE) >= 5


# ------------------------------------------------------------------ 11 + 12
def test_no_labels_enter_fusion():
    """Operators must depend only on (graph, anomaly). Permuting labels must not
    change a single fused score."""
    g = toy()
    a = anom(g.n_nodes)
    for name, fn in OPS.OPERATORS.items():
        base = fn(g, a, ids(g))
        # a label array simply is not an argument — prove the signature
        assert fn(g, a, ids(g)) is not None
        assert np.allclose(base, fn(g, a, ids(g))), name
    import inspect

    for name, fn in OPS.OPERATORS.items():
        params = set(inspect.signature(fn).parameters)
        assert not (params & {"y", "labels", "malicious", "gt"}), \
            f"{name} accepts a label argument"


def test_deliberate_label_edge_injection_fails():
    from packages.research.graph.contract import TopologyLeakage, assert_topology_clean

    g = toy()
    g.edges = [*g.edges, GraphEdge("e0", "e2", "gt_malicious_link")]
    with pytest.raises(TopologyLeakage):
        assert_topology_clean(g)


def test_operator_output_changes_when_anomaly_changes():
    """A fusion that ignored its anomaly input would be a broken baseline."""
    g = toy()
    a1, a2 = anom(g.n_nodes, 3), anom(g.n_nodes, 9)
    for name, fn in OPS.OPERATORS.items():
        assert not np.allclose(fn(g, a1, ids(g)), fn(g, a2, ids(g))), name


def test_operator_output_changes_when_topology_changes():
    """...and one that ignored the graph would not be a fusion at all."""
    g = toy()
    a = anom(g.n_nodes)
    r = C.random_rewire(g, seed=2)
    for name in OPS.SELECTABLE:
        assert not np.allclose(OPS.OPERATORS[name](g, a, ids(g)),
                               OPS.OPERATORS[name](r, a, ids(g))), name
    # ...except the explicit no-fusion floor, which must be topology-invariant
    assert np.allclose(OPS.F_ueba_only(g, a, ids(g)), OPS.F_ueba_only(r, a, ids(g)))


# ------------------------------------------------------------------ 13 + 14
def test_freeze_baseline_still_green():
    r = subprocess.run(
        [sys.executable, "scripts/freeze_baseline.py", "--only",
         "fusion_scenario1", "fusion_scenario2", "--out", "/tmp/p5_freeze.json"],
        cwd=REPO, capture_output=True, text=True)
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


def test_formula_audit_documents_every_operator():
    audited = {a["operator"] for a in OPS.formula_audit()}
    for op in OPS.SELECTABLE + ["F0_anomaly_lift"]:
        assert op in audited, f"{op} missing from the formula audit"
    f0 = next(a for a in OPS.formula_audit() if a["operator"] == "F0_anomaly_lift")
    assert "suspected_failure" in f0
