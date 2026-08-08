#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 3 — deterministic graph construction.

Two builders, deliberately different in shape because the two datasets support
genuinely different topology:

  build_ton_iot_graph      typed BIPARTITE event <-> entity graph
  build_prahari_graph      the EXISTING PRAHARÍ event-similarity graph

Why bipartite for TON_IoT: an event-similarity graph connects every pair of
events sharing an entity. TON_IoT has 51 source IPs over 211 043 events — one of
them carries 61 633 events, which alone would be ~1.9 billion edges. A bipartite
event<->entity graph expresses exactly the same relational information (two
events sharing an entity are two hops apart) in ~600 000 edges, and message
passing propagates between them in two rounds. This is a representation choice
made for tractability, and it is declared in the graph config so it is part of
the graph hash.

Why the existing graph for PRAHARÍ: Phase 3 asks whether PRAHARÍ's OWN topology
carries information. Rebuilding it differently would answer a different
question. `services.graph.fuse.build_similarity_graph` is used unchanged, and
edges are typed by which entity kind produced them so G5 can ablate relation
families.

TON_IoT HAS NO TIMESTAMP (Phase 1 established this), so no temporal graph
experiment is possible there and none is fabricated — the runner reports
GRAPH_EXPERIMENT_UNAVAILABLE for that arm.
"""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np

_REPO_ROOT = Path(__file__).resolve().parents[3]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.datasets.contract import CanonicalDataset  # noqa: E402
from packages.research.graph.contract import (  # noqa: E402
    GraphEdge,
    GraphNode,
    GraphSnapshot,
    assert_topology_clean,
)

#: TON_IoT relation families. `USES_SERVICE` is deliberately included as an
#: ATTRIBUTE-DERIVED relation: ablating it tells us whether apparent "topology"
#: value is really attribute similarity wearing a graph costume.
TON_RELATIONS = {
    "HAS_SRC": "src_ip",
    "HAS_DST": "dst_ip",
    "USES_SERVICE": "service",
}

#: PRAHARÍ entity kinds, typed as relation families for the edge-type ablation.
PRAHARI_RELATIONS = ("host", "process", "file", "extip", "user")


def build_ton_iot_graph(
    ds: CanonicalDataset,
    *,
    relations: tuple[str, ...] = ("HAS_SRC", "HAS_DST", "USES_SERVICE"),
    max_events: int | None = None,
    seed: int = 42,
    dataset_fingerprint: dict | None = None,
    split_sha256: str = "",
    feature_columns: list[str] | None = None,
    node_features: np.ndarray | None = None,
) -> GraphSnapshot:
    """Typed bipartite event <-> entity graph over the TON_IoT canonical frame."""
    frame = ds.frame
    if max_events is not None and len(frame) > max_events:
        # deterministic stratified subsample so the graph stays tractable;
        # declared in the config and therefore inside the graph hash
        rng = np.random.default_rng(seed)
        y = frame["label"].to_numpy()
        keep = []
        for cls in np.unique(y):
            ci = np.where(y == cls)[0]
            n = max(1, int(round(len(ci) * max_events / len(frame))))
            keep.append(rng.choice(ci, size=min(n, len(ci)), replace=False))
        sel = np.sort(np.concatenate(keep))
        frame = frame.iloc[sel].reset_index(drop=True)
        if node_features is not None:
            node_features = node_features[sel]

    id_col = ds.id_column
    event_ids = frame[id_col].astype(str).tolist()

    nodes: list[GraphNode] = [
        GraphNode(node_id=e, node_type="event", attr_index=i)
        for i, e in enumerate(event_ids)
    ]
    edges: list[GraphEdge] = []
    seen_entities: dict[str, str] = {}

    for rel in relations:
        col = TON_RELATIONS.get(rel)
        if col is None or col not in frame.columns:
            continue
        vals = frame[col].astype(str).to_numpy()
        ntype = {"src_ip": "ip_src", "dst_ip": "ip_dst", "service": "service"}[col]
        for eid, v in zip(event_ids, vals):
            if v in ("", "-", "nan", "None"):
                continue  # absent value: no edge invented
            ent_id = f"{ntype}:{v}"
            if ent_id not in seen_entities:
                seen_entities[ent_id] = ntype
            edges.append(GraphEdge(source=eid, destination=ent_id, edge_type=rel))

    nodes += [
        GraphNode(node_id=k, node_type=v, attr_index=-1)
        for k, v in sorted(seen_entities.items())
    ]

    g = GraphSnapshot(
        graph_id="ton_iot.bipartite",
        dataset_id=ds.identity.dataset_id,
        nodes=nodes,
        edges=edges,
        config={
            "structure": "bipartite event<->entity",
            "relations": list(relations),
            "max_events": max_events,
            "subsample_seed": seed if max_events else None,
            "rationale": (
                "event-similarity cliques are infeasible here: one source IP "
                "carries 61 633 events (~1.9e9 edges); the bipartite form "
                "expresses the same relations in ~6e5 edges"
            ),
        },
        dataset_fingerprint=dataset_fingerprint or {},
        split_sha256=split_sha256,
        feature_columns=tuple(feature_columns or ()),
        node_features=node_features,
        notes={"has_timestamps": False,
               "temporal_graph": "GRAPH_EXPERIMENT_UNAVAILABLE (no timestamp in this distribution)"},
    )
    assert_topology_clean(g)
    return g


def build_prahari_graph(
    scenario: str,
    *,
    relations: tuple[str, ...] = PRAHARI_RELATIONS,
    feature_columns: list[str] | None = None,
    node_features: np.ndarray | None = None,
) -> tuple[GraphSnapshot, dict]:
    """PRAHARÍ's OWN event-similarity graph, typed by entity kind.

    Uses `services.graph.fuse` unchanged — the frozen production construction —
    and records which entity kind produced each edge so relation families can be
    ablated. Returns (snapshot, context) where context carries the frame,
    entities and the networkx graph the frozen downstream needs.
    """
    from services.graph.fuse import (
        active_graph_kinds,
        build_similarity_graph,
        compute_idf,
        graph_entities,
        load_event_data,
    )

    from packages.research.graph.scenarios import select_scenario

    cfg = select_scenario(scenario)
    df, entities = load_event_data(cfg["events"], cfg["scores"])
    gent = graph_entities(entities, df)
    kinds = active_graph_kinds(df, entities)

    # restrict to the requested relation families (G5 ablation)
    want = set(relations) & set(kinds)
    gent_r = {eid: {e for e in es if e[0] in want} for eid, es in gent.items()}
    idf = compute_idf(gent_r, len(df))
    nxg = build_similarity_graph(df, gent_r, idf)

    # type each edge by the entity kinds the two events share
    ent_of = {eid: {e for e in es if e[0] in want} for eid, es in gent_r.items()}
    edges: list[GraphEdge] = []
    for u, v, d in nxg.edges(data=True):
        shared = {k for k, _ in (ent_of.get(u, set()) & ent_of.get(v, set()))}
        etype = "+".join(sorted(shared)) if shared else "unknown"
        edges.append(
            GraphEdge(source=u, destination=v, edge_type=etype,
                      weight=float(d.get("weight", 1.0)))
        )

    order = df["event_id"].astype(str).tolist()
    nodes = [GraphNode(node_id=e, node_type="event", attr_index=i)
             for i, e in enumerate(order)]

    g = GraphSnapshot(
        graph_id=f"prahari.{scenario}.similarity",
        dataset_id=f"prahari.{scenario}",
        nodes=nodes,
        edges=edges,
        config={
            "structure": "event-similarity (frozen services.graph.fuse)",
            "relations": sorted(want),
            "auto_mode": "insider" if "user" in kinds else "external",
            "window_hours": 48,
            "decay_tau_hours": 24.0,
        },
        feature_columns=tuple(feature_columns or ()),
        node_features=node_features,
        notes={"has_timestamps": True},
    )
    assert_topology_clean(g)
    return g, {"df": df, "entities": entities, "nx": nxg, "kinds": kinds, "paths": cfg}


def to_sparse_adjacency(g: GraphSnapshot, *, symmetric: bool = True):
    """Symmetric-normalised sparse adjacency with self-loops, as torch COO."""
    import torch

    idx = g.index()
    n = len(g.nodes)
    rows, cols, vals = [], [], []
    for e in g.edges:
        a, b = idx[e.source], idx[e.destination]
        rows.append(a)
        cols.append(b)
        vals.append(float(e.weight))
        if symmetric:
            rows.append(b)
            cols.append(a)
            vals.append(float(e.weight))
    rows += list(range(n))
    cols += list(range(n))
    vals += [1.0] * n

    i = torch.tensor([rows, cols], dtype=torch.long)
    v = torch.tensor(vals, dtype=torch.float32)
    A = torch.sparse_coo_tensor(i, v, (n, n)).coalesce()
    deg = torch.sparse.sum(A, dim=1).to_dense().clamp(min=1e-12)
    dinv = deg.pow(-0.5)
    ii = A.indices()
    vv = A.values() * dinv[ii[0]] * dinv[ii[1]]
    return torch.sparse_coo_tensor(ii, vv, (n, n)).coalesce()


def identity_adjacency(g: GraphSnapshot):
    """Self-loops only — the G1 capacity control."""
    import torch

    n = len(g.nodes)
    i = torch.arange(n)
    return torch.sparse_coo_tensor(
        torch.stack([i, i]), torch.ones(n), (n, n)
    ).coalesce()
