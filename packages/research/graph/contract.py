#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 3 — the research graph contract.

A deterministic, content-addressed representation of relational topology, so a
change in the GRAPH can never be confused with a change in the model — the same
discipline Phase 1 applied to datasets and Phase 2 to windows.

Types:

  GraphNode        typed node with attributes
  GraphEdge        typed edge, optionally timestamped
  GraphSnapshot    the whole graph + its provenance
  GraphFingerprint content hash of nodes, edges, relation types and config

THE CENTRAL RULE: labels never enter topology. An edge may not be derived from
ground truth, and `assert_topology_clean` rejects any relation type or attribute
whose name looks label-derived. Phase 3's whole question — does topology carry
information? — is meaningless if the topology was built from the answer.

Hashing is layered so an experiment can attribute a difference:

  node_sha256      the node set and their types
  edge_sha256      the edge set, ordered canonically
  relation_sha256  the relation-type vocabulary
  config_sha256    the construction configuration
  graph_sha256     all of the above together
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

_REPO_ROOT = Path(__file__).resolve().parents[3]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.datasets.fingerprint import sha256_json  # noqa: E402

GRAPH_CONVENTION_VERSION = "1"

#: Tokens that mark a name as ground-truth-derived. Matched on separated tokens
#: (never substrings) — the same lesson as the Phase 1 `dns_qclass` false alarm.
_FORBIDDEN_TOKENS = frozenset(
    {
        "label", "labels", "attack", "attacks", "malicious", "benign",
        "severity", "class", "target", "truth", "groundtruth", "gt",
        "incident", "stage", "technique", "scenario",
    }
)
_FORBIDDEN_PREFIXES = ("gt_", "is_malicious", "is_attack")


def _tokens(name: str) -> set[str]:
    import re

    return {t for t in re.split(r"[^a-z0-9]+", name.lower()) if t}


def looks_label_derived(name: str) -> bool:
    low = name.lower()
    if low.startswith(_FORBIDDEN_PREFIXES):
        return True
    return bool(_tokens(name) & _FORBIDDEN_TOKENS)


class TopologyLeakage(AssertionError):
    """Raised when ground truth would enter the graph. Always fatal."""


@dataclass(frozen=True)
class GraphNode:
    node_id: str
    node_type: str          # event | host | user | ip | process | file | service ...
    attr_index: int = -1    # row into the feature matrix, -1 == no attributes

    def to_tuple(self) -> tuple:
        return (self.node_id, self.node_type, self.attr_index)


@dataclass(frozen=True)
class GraphEdge:
    source: str
    destination: str
    edge_type: str
    weight: float = 1.0
    timestamp: str | None = None

    def to_tuple(self) -> tuple:
        return (
            self.source,
            self.destination,
            self.edge_type,
            round(float(self.weight), 9),
            self.timestamp or "",
        )


@dataclass
class GraphSnapshot:
    """A typed graph plus the provenance needed to reproduce it."""

    graph_id: str
    dataset_id: str
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    config: dict = field(default_factory=dict)
    dataset_fingerprint: dict = field(default_factory=dict)
    split_sha256: str = ""
    feature_columns: tuple[str, ...] = ()
    node_features: np.ndarray | None = None    # (n_nodes, n_feat), row = attr_index
    notes: dict = field(default_factory=dict)

    # -- derived views -------------------------------------------------------
    @property
    def n_nodes(self) -> int:
        return len(self.nodes)

    @property
    def n_edges(self) -> int:
        return len(self.edges)

    @property
    def relation_types(self) -> list[str]:
        return sorted({e.edge_type for e in self.edges})

    @property
    def node_types(self) -> list[str]:
        return sorted({n.node_type for n in self.nodes})

    def index(self) -> dict[str, int]:
        return {n.node_id: i for i, n in enumerate(self.nodes)}

    def degree(self) -> np.ndarray:
        idx = self.index()
        deg = np.zeros(len(self.nodes), dtype=np.int64)
        for e in self.edges:
            deg[idx[e.source]] += 1
            deg[idx[e.destination]] += 1
        return deg

    def edges_of_type(self, *types: str) -> list[GraphEdge]:
        want = set(types)
        return [e for e in self.edges if e.edge_type in want]

    def summary(self) -> dict:
        deg = self.degree()
        return {
            "graph_id": self.graph_id,
            "dataset_id": self.dataset_id,
            "n_nodes": self.n_nodes,
            "n_edges": self.n_edges,
            "node_types": {t: sum(1 for n in self.nodes if n.node_type == t)
                           for t in self.node_types},
            "relation_types": {t: sum(1 for e in self.edges if e.edge_type == t)
                               for t in self.relation_types},
            "degree_mean": float(deg.mean()) if len(deg) else 0.0,
            "degree_max": int(deg.max()) if len(deg) else 0,
            "isolated_nodes": int((deg == 0).sum()),
            "config": self.config,
        }


@dataclass
class GraphFingerprint:
    graph_id: str
    node_sha256: str
    edge_sha256: str
    relation_sha256: str
    config_sha256: str
    graph_sha256: str
    n_nodes: int
    n_edges: int

    def to_dict(self) -> dict:
        return dict(self.__dict__)


def fingerprint_graph(g: GraphSnapshot) -> GraphFingerprint:
    """Deterministic content hash. Edge order is canonicalised by sorting."""
    node_h = sha256_json([n.to_tuple() for n in g.nodes])
    edge_h = sha256_json(sorted(e.to_tuple() for e in g.edges))
    rel_h = sha256_json(g.relation_types)
    cfg_h = sha256_json(g.config)
    all_h = sha256_json(
        {
            "convention": GRAPH_CONVENTION_VERSION,
            "graph_id": g.graph_id,
            "dataset_id": g.dataset_id,
            "nodes": node_h,
            "edges": edge_h,
            "relations": rel_h,
            "config": cfg_h,
            "dataset_canonical": g.dataset_fingerprint.get("canonical_sha256", ""),
            "split": g.split_sha256,
            "features": list(g.feature_columns),
        }
    )
    return GraphFingerprint(
        graph_id=g.graph_id,
        node_sha256=node_h,
        edge_sha256=edge_h,
        relation_sha256=rel_h,
        config_sha256=cfg_h,
        graph_sha256=all_h,
        n_nodes=g.n_nodes,
        n_edges=g.n_edges,
    )


def assert_topology_clean(g: GraphSnapshot) -> None:
    """Reject any graph whose structure could encode ground truth.

    Checks relation types, node types, the construction config and the feature
    column names. Raises `TopologyLeakage` — never warns, never drops silently.
    """
    bad_rel = [t for t in g.relation_types if looks_label_derived(t)]
    if bad_rel:
        raise TopologyLeakage(
            f"relation type(s) derived from ground truth: {bad_rel}. "
            "Topology must never be built from labels."
        )
    bad_nt = [t for t in g.node_types if looks_label_derived(t)]
    if bad_nt:
        raise TopologyLeakage(f"node type(s) derived from ground truth: {bad_nt}")

    bad_feat = [c for c in g.feature_columns if looks_label_derived(c)]
    if bad_feat:
        raise TopologyLeakage(f"node feature(s) derived from ground truth: {bad_feat}")

    for k, v in (g.config or {}).items():
        if looks_label_derived(str(k)):
            raise TopologyLeakage(f"graph config key derived from ground truth: {k!r}")
        if isinstance(v, str) and looks_label_derived(v):
            raise TopologyLeakage(f"graph config value derived from ground truth: {k}={v!r}")
        if isinstance(v, (list, tuple)):
            bad = [x for x in v if isinstance(x, str) and looks_label_derived(x)]
            if bad:
                raise TopologyLeakage(f"graph config {k} contains label-derived entries: {bad}")

    # PRAHARÍ's own guard, applied to the node feature set
    if g.feature_columns:
        from services.ueba.features import assert_no_leakage

        assert_no_leakage(list(g.feature_columns))


def validate_graph(g: GraphSnapshot) -> list[str]:
    """Structural problems. Empty list == valid."""
    problems: list[str] = []
    ids = [n.node_id for n in g.nodes]
    if len(set(ids)) != len(ids):
        problems.append(f"{len(ids) - len(set(ids))} duplicate node id(s)")
    known = set(ids)
    dangling = [
        e for e in g.edges if e.source not in known or e.destination not in known
    ]
    if dangling:
        problems.append(f"{len(dangling)} edge(s) reference unknown nodes")
    self_loops = [e for e in g.edges if e.source == e.destination]
    if self_loops:
        problems.append(f"{len(self_loops)} self-loop(s) in the declared edge set")
    if g.node_features is not None:
        n_attr = sum(1 for n in g.nodes if n.attr_index >= 0)
        if g.node_features.shape[0] < n_attr:
            problems.append(
                f"feature matrix has {g.node_features.shape[0]} rows for "
                f"{n_attr} attributed nodes"
            )
    if not g.edges:
        problems.append("graph has no edges")
    return problems
