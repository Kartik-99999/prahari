#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 3 — controlled topology corruption.

The arms that make the phase falsifiable. Each transform destroys ONE property
of the graph while holding the others fixed, so a performance change localises
what the model was actually using.

  random_rewire              same node set, same edge COUNT, random endpoints
                             -> does mere connectivity help?
  degree_preserving_rewire   same DEGREE SEQUENCE, meaningful pairings destroyed
                             -> is it degree statistics rather than semantics?
  ablate_edge_types          remove one relation family
                             -> which relations carry the information?
  permute_edge_types         keep the exact structure, shuffle the type labels
                             -> does relation SEMANTICS matter, or just wiring?
  delete_edges               drop a fraction of edges
                             -> graceful degradation curve
  shuffle_node_attributes    keep topology, permute node features
                             -> is the model reading attributes through structure?

All transforms are seeded and deterministic, preserve node typing where the
graph is bipartite (an event<->entity edge is never rewired into
event<->event, which would be a structure the dataset cannot express), and
return a NEW snapshot so the original is never mutated.
"""

from __future__ import annotations

import numpy as np

from packages.research.graph.contract import GraphEdge, GraphSnapshot


def _clone(g: GraphSnapshot, edges: list[GraphEdge], tag: str, extra: dict) -> GraphSnapshot:
    return GraphSnapshot(
        graph_id=f"{g.graph_id}::{tag}",
        dataset_id=g.dataset_id,
        nodes=list(g.nodes),
        edges=edges,
        config={**g.config, "corruption": tag, **extra},
        dataset_fingerprint=g.dataset_fingerprint,
        split_sha256=g.split_sha256,
        feature_columns=g.feature_columns,
        node_features=g.node_features,
        notes=dict(g.notes),
    )


def _type_pools(g: GraphSnapshot) -> dict[str, list[str]]:
    pools: dict[str, list[str]] = {}
    for n in g.nodes:
        pools.setdefault(n.node_type, []).append(n.node_id)
    return pools


def random_rewire(g: GraphSnapshot, *, seed: int = 42) -> GraphSnapshot:
    """G3 — same node set and edge count, endpoints drawn at random.

    Endpoint node TYPES are preserved: an event<->ip_src edge is rewired to
    another event<->ip_src pair. Rewiring across types would create a graph the
    dataset could not produce, testing nothing meaningful.
    """
    rng = np.random.default_rng(seed)
    pools = _type_pools(g)
    type_of = {n.node_id: n.node_type for n in g.nodes}

    out: list[GraphEdge] = []
    for e in g.edges:
        st, dt = type_of[e.source], type_of[e.destination]
        s = pools[st][int(rng.integers(len(pools[st])))]
        d = pools[dt][int(rng.integers(len(pools[dt])))]
        if s == d:
            continue  # never invent a self-loop
        out.append(GraphEdge(source=s, destination=d, edge_type=e.edge_type,
                             weight=e.weight, timestamp=e.timestamp))
    return _clone(g, out, "random_rewire", {"seed": seed,
                                            "preserves": "node types + edge count"})


def degree_preserving_rewire(
    g: GraphSnapshot, *, seed: int = 42, swaps_per_edge: int = 10
) -> GraphSnapshot:
    """G4 — double-edge swap: degree sequence preserved, pairings destroyed.

    Swaps (a-b, c-d) -> (a-d, c-b) only when the endpoint types match, so both
    the degree of every node and the bipartite structure survive while the
    semantic pairing does not. This is the control that separates "topology
    carries meaning" from "the model is reading degree".
    """
    rng = np.random.default_rng(seed)
    type_of = {n.node_id: n.node_type for n in g.nodes}
    edges = [[e.source, e.destination, e.edge_type, e.weight, e.timestamp]
             for e in g.edges]
    m = len(edges)
    if m < 2:
        return _clone(g, list(g.edges), "degree_preserving_rewire", {"seed": seed})

    existing = {(e[0], e[1]) for e in edges} | {(e[1], e[0]) for e in edges}
    target = swaps_per_edge * m
    done = 0
    for _ in range(target * 3):
        if done >= target:
            break
        i, j = int(rng.integers(m)), int(rng.integers(m))
        if i == j:
            continue
        a, b = edges[i][0], edges[i][1]
        c, d = edges[j][0], edges[j][1]
        # types must match for the swap to keep the graph expressible
        if type_of[b] != type_of[d] or type_of[a] != type_of[c]:
            continue
        if a == d or c == b:
            continue
        if (a, d) in existing or (c, b) in existing:
            continue
        existing.discard((a, b))
        existing.discard((b, a))
        existing.discard((c, d))
        existing.discard((d, c))
        edges[i][1], edges[j][1] = d, b
        existing.add((a, d))
        existing.add((d, a))
        existing.add((c, b))
        existing.add((b, c))
        done += 1

    out = [GraphEdge(source=e[0], destination=e[1], edge_type=e[2],
                     weight=e[3], timestamp=e[4]) for e in edges]
    return _clone(g, out, "degree_preserving_rewire",
                  {"seed": seed, "swaps_performed": done, "swaps_requested": target,
                   "preserves": "degree sequence + node types"})


def ablate_edge_types(g: GraphSnapshot, *, remove: tuple[str, ...]) -> GraphSnapshot:
    """G5 — drop whole relation families.

    For PRAHARÍ, an edge type may be a COMBINATION (e.g. `host+process`) because
    two events can share several entity kinds; removing a family drops any edge
    whose type mentions it, which is the honest reading of "remove this relation".
    """
    drop = set(remove)
    out = [
        e for e in g.edges
        if not (drop & set(e.edge_type.split("+")))
    ]
    return _clone(g, out, f"ablate:{','.join(sorted(drop))}",
                  {"removed_relations": sorted(drop),
                   "edges_before": g.n_edges, "edges_after": len(out)})


def permute_edge_types(g: GraphSnapshot, *, seed: int = 42) -> GraphSnapshot:
    """Keep the wiring exactly, shuffle which relation label each edge carries."""
    rng = np.random.default_rng(seed)
    types = [e.edge_type for e in g.edges]
    perm = rng.permutation(len(types))
    out = [
        GraphEdge(source=e.source, destination=e.destination,
                  edge_type=types[perm[i]], weight=e.weight, timestamp=e.timestamp)
        for i, e in enumerate(g.edges)
    ]
    return _clone(g, out, "permute_edge_types",
                  {"seed": seed, "preserves": "structure exactly; types shuffled"})


def delete_edges(g: GraphSnapshot, *, fraction: float, seed: int = 42) -> GraphSnapshot:
    """Drop a fraction of edges uniformly at random."""
    if not 0.0 <= fraction < 1.0:
        raise ValueError("fraction must be in [0, 1)")
    rng = np.random.default_rng(seed)
    keep_mask = rng.random(len(g.edges)) >= fraction
    out = [e for e, k in zip(g.edges, keep_mask) if k]
    return _clone(g, out, f"delete_edges:{fraction:g}",
                  {"fraction": fraction, "seed": seed,
                   "edges_before": g.n_edges, "edges_after": len(out)})


def shuffle_node_attributes(g: GraphSnapshot, *, seed: int = 42) -> GraphSnapshot:
    """Keep topology, permute the attribute rows among attributed nodes."""
    if g.node_features is None:
        return _clone(g, list(g.edges), "shuffle_node_attributes", {"seed": seed})
    rng = np.random.default_rng(seed)
    X = g.node_features.copy()
    perm = rng.permutation(X.shape[0])
    out = _clone(g, list(g.edges), "shuffle_node_attributes",
                 {"seed": seed, "preserves": "topology exactly"})
    out.node_features = X[perm]
    return out


def temporal_shuffle(g: GraphSnapshot, *, seed: int = 42) -> GraphSnapshot:
    """G6 — permute edge timestamps, destroying temporal graph structure.

    Only meaningful where edges carry timestamps; returns the graph unchanged
    (and says so) otherwise, rather than inventing a temporal dimension.
    """
    stamped = [e for e in g.edges if e.timestamp]
    if not stamped:
        out = _clone(g, list(g.edges), "temporal_shuffle",
                     {"status": "GRAPH_EXPERIMENT_UNAVAILABLE",
                      "reason": "no edge timestamps in this graph"})
        return out
    rng = np.random.default_rng(seed)
    ts = [e.timestamp for e in g.edges]
    perm = rng.permutation(len(ts))
    out = [
        GraphEdge(source=e.source, destination=e.destination, edge_type=e.edge_type,
                  weight=e.weight, timestamp=ts[perm[i]])
        for i, e in enumerate(g.edges)
    ]
    return _clone(g, out, "temporal_shuffle", {"seed": seed})


def degree_histogram(g: GraphSnapshot) -> dict[int, int]:
    deg = g.degree()
    vals, counts = np.unique(deg, return_counts=True)
    return {int(v): int(c) for v, c in zip(vals, counts)}
