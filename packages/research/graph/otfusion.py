#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 4 — OT graph construction, pruning and NON-ML fusion.

Phase 3 found that topology helps in exactly one domain (OT/Modbus) and that the
dominant `host` relation family may be diluting rather than carrying the signal.
Phase 4 asks whether that result can be explained and operationalised with LESS
complexity — so the centre of gravity here is the **non-neural** fusion, not the
GCN.

Two structural facts about the OT scenario drive the design, both measured:

  * The fusion graph has only FIVE hosts and FIVE users over 1 330 events, so
    host co-occurrence forms near-cliques: 34 963 of 35 065 edges (99.7%) carry
    the `host` pivot.
  * **The PLC is not a graph pivot at all.** `services.graph.fuse.load_event_data`
    creates an `extip` entity only for NON-internal addresses, and PLCs live on
    the internal OT segment (172.16/16). Two events writing to the same PLC are
    therefore connected only if they happen to share a host or a user.

`asset_entities` adds an explicit `plc` pivot (internal Modbus destination) as a
DECLARED graph-construction change. It is an addition to the fusion mechanism —
the thing Phase 4 is allowed to vary — and never touches events, features, UEBA,
TAU or incident assembly.

The non-ML fusions are deliberately strong. A weak statistical baseline would
make the GCN look good for free, which is the opposite of what this phase is for.
"""

from __future__ import annotations

import math
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
from scipy.stats import rankdata

_REPO_ROOT = Path(__file__).resolve().parents[3]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

MODBUS_PORT = 502


def pct(x: np.ndarray) -> np.ndarray:
    """Percentile-rank to [0,1] — identical calibration to PRAHARÍ's fused_score."""
    return rankdata(x, method="average") / len(x)


# --------------------------------------------------------------------------
# entities
# --------------------------------------------------------------------------
def asset_entities(events: list[dict], entities: dict, hm) -> dict:
    """Augment the frozen entity map with an explicit PLC/asset pivot.

    A DECLARED construction change: the frozen extractor never emits an entity
    for an internal destination, so PLC identity is invisible to fusion. Here a
    Modbus destination (dst.port 502) becomes a `plc` entity keyed by its
    address, letting two events that touch the same controller be adjacent.

    Nothing is fabricated: the pivot exists only where the event actually
    carries a Modbus destination.
    """
    out = {k: set(v) for k, v in entities.items()}
    for e in events:
        eid = e.get("event_id")
        if eid not in out:
            continue
        dst = e.get("dst") or {}
        ip, port = dst.get("ip"), dst.get("port")
        if ip and port == MODBUS_PORT and hm.is_internal(ip):
            out[eid].add(("plc", str(ip)))
    return out


def restrict(entities: dict, kinds: set[str]) -> dict:
    return {k: {e for e in v if e[0] in kinds} for k, v in entities.items()}


def present_kinds(entities: dict) -> list[str]:
    return sorted({k for v in entities.values() for k, _ in v})


# --------------------------------------------------------------------------
# graph statistics (host-dominance investigation)
# --------------------------------------------------------------------------
def graph_stats(g, y: np.ndarray, event_ids: list[str]) -> dict:
    """Structural + label-aware descriptive statistics.

    Labels are used for DESCRIPTION ONLY (neighbour composition); nothing here
    feeds a model.
    """
    idx = {e: i for i, e in enumerate(event_ids)}
    deg = np.zeros(len(event_ids), dtype=np.int64)
    adj: dict[int, list[int]] = defaultdict(list)
    for e in g.edges:
        a, b = idx.get(e.source), idx.get(e.destination)
        if a is None or b is None:
            continue
        deg[a] += 1
        deg[b] += 1
        adj[a].append(b)
        adj[b].append(a)

    types = [e.edge_type for e in g.edges]
    counts: dict[str, int] = defaultdict(int)
    for t in types:
        counts[t] += 1
    total = max(1, len(types))
    entropy = -sum((c / total) * math.log(c / total, 2) for c in counts.values())

    mal_nb, ben_nb = [], []
    for i in range(len(event_ids)):
        nb = adj.get(i, [])
        if not nb:
            mal_nb.append(0.0)
            ben_nb.append(0.0)
            continue
        frac = float(np.mean([y[j] for j in nb]))
        (mal_nb if y[i] else ben_nb).append(frac)

    import networkx as nx

    nxg = nx.Graph()
    nxg.add_nodes_from(range(len(event_ids)))
    nxg.add_edges_from((idx[e.source], idx[e.destination]) for e in g.edges
                       if e.source in idx and e.destination in idx)
    comps = [len(c) for c in nx.connected_components(nxg)]

    return {
        "n_nodes": len(event_ids),
        "n_edges": g.n_edges,
        "edge_types": dict(sorted(counts.items(), key=lambda kv: -kv[1])),
        "relation_entropy_bits": round(entropy, 4),
        "degree_mean": round(float(deg.mean()), 2),
        "degree_median": int(np.median(deg)),
        "degree_max": int(deg.max()) if len(deg) else 0,
        "isolated_nodes": int((deg == 0).sum()),
        "n_components": len(comps),
        "largest_component": max(comps) if comps else 0,
        "malicious_degree_mean": round(float(deg[y.astype(bool)].mean()), 2) if y.any() else None,
        "benign_degree_mean": round(float(deg[~y.astype(bool)].mean()), 2),
        "malicious_neighbour_malicious_frac": round(float(np.mean(mal_nb)), 4) if mal_nb else None,
        "benign_neighbour_malicious_frac": round(float(np.mean(ben_nb)), 4) if ben_nb else None,
    }


# --------------------------------------------------------------------------
# NON-ML topology-aware fusion (mandatory baselines)
# --------------------------------------------------------------------------
def _adjacency_lists(g, event_ids: list[str]):
    idx = {e: i for i, e in enumerate(event_ids)}
    nbr: dict[int, list[tuple[int, float]]] = defaultdict(list)
    for e in g.edges:
        a, b = idx.get(e.source), idx.get(e.destination)
        if a is None or b is None or a == b:
            continue
        w = float(e.weight)
        nbr[a].append((b, w))
        nbr[b].append((a, w))
    return nbr


def neighbour_mean(g, anomaly: np.ndarray, event_ids: list[str], *, blend: float = 0.5) -> np.ndarray:
    """Weighted mean of neighbour anomaly, blended with the node's own score.

    The most obvious topology-aware statistic there is: an event is suspicious
    if its neighbours are. `blend` weights own score vs neighbourhood.
    Isolated nodes fall back to their own score rather than to zero, which would
    otherwise punish them for having no edges.
    """
    nbr = _adjacency_lists(g, event_ids)
    out = np.empty(len(event_ids))
    for i in range(len(event_ids)):
        nb = nbr.get(i)
        if not nb:
            out[i] = anomaly[i]
            continue
        w = np.array([x[1] for x in nb])
        a = np.array([anomaly[x[0]] for x in nb])
        out[i] = blend * anomaly[i] + (1 - blend) * float((w * a).sum() / max(1e-12, w.sum()))
    return pct(out)


def neighbour_max(g, anomaly: np.ndarray, event_ids: list[str], *, blend: float = 0.5) -> np.ndarray:
    """Blend of own score with the single most suspicious neighbour."""
    nbr = _adjacency_lists(g, event_ids)
    out = np.empty(len(event_ids))
    for i in range(len(event_ids)):
        nb = nbr.get(i)
        out[i] = anomaly[i] if not nb else (
            blend * anomaly[i] + (1 - blend) * max(anomaly[j] for j, _ in nb)
        )
    return pct(out)


def degree_normalised_mass(g, anomaly: np.ndarray, event_ids: list[str]) -> np.ndarray:
    """sum(w * a_neighbour) / sqrt(degree) — mass, damped by hub-ness."""
    nbr = _adjacency_lists(g, event_ids)
    out = np.empty(len(event_ids))
    for i in range(len(event_ids)):
        nb = nbr.get(i)
        if not nb:
            out[i] = anomaly[i]
            continue
        mass = sum(w * anomaly[j] for j, w in nb)
        out[i] = anomaly[i] + mass / math.sqrt(len(nb))
    return pct(out)


def khop_mass(g, anomaly: np.ndarray, event_ids: list[str], *, hops: int = 2,
              decay: float = 0.5) -> np.ndarray:
    """Damped k-hop anomaly diffusion — the statistical analogue of stacking
    message-passing layers, with no learned parameters."""
    nbr = _adjacency_lists(g, event_ids)
    cur = anomaly.astype(float).copy()
    acc = anomaly.astype(float).copy()
    for h in range(1, hops + 1):
        nxt = np.zeros_like(cur)
        for i in range(len(event_ids)):
            nb = nbr.get(i)
            if not nb:
                nxt[i] = cur[i]
                continue
            w = np.array([x[1] for x in nb])
            v = np.array([cur[x[0]] for x in nb])
            nxt[i] = float((w * v).sum() / max(1e-12, w.sum()))
        acc = acc + (decay ** h) * nxt
        cur = nxt
    return pct(acc)


def anomaly_lift(g, anomaly: np.ndarray, event_ids: list[str], *, alpha: float = 0.85) -> np.ndarray:
    """PRAHARÍ's own anomaly-lift fusion, computed over an ARBITRARY graph.

    Identical mathematics to `services.graph.fuse.run_fusion` (personalized PR
    divided by uniform PR), so B0 and 'lift over the pruned graph' differ only
    by which edges exist.
    """
    import networkx as nx

    nxg = nx.Graph()
    nxg.add_nodes_from(event_ids)
    for e in g.edges:
        if e.weight > 0:
            nxg.add_edge(e.source, e.destination, weight=float(e.weight))
    eps = 1e-9
    tp = {e: float(a) + eps for e, a in zip(event_ids, anomaly)}
    pr = nx.pagerank(nxg, alpha=alpha, personalization=tp, weight="weight",
                     max_iter=300, tol=1e-10)
    base = nx.pagerank(nxg, alpha=alpha, weight="weight", max_iter=300, tol=1e-10)
    lift = np.array([pr[e] / (base[e] + 1e-15) for e in event_ids])
    return pct(lift)


def personalized_pr(g, anomaly: np.ndarray, event_ids: list[str], *, alpha: float = 0.85) -> np.ndarray:
    """Personalized PageRank WITHOUT the uniform-PR denominator."""
    import networkx as nx

    nxg = nx.Graph()
    nxg.add_nodes_from(event_ids)
    for e in g.edges:
        if e.weight > 0:
            nxg.add_edge(e.source, e.destination, weight=float(e.weight))
    eps = 1e-9
    tp = {e: float(a) + eps for e, a in zip(event_ids, anomaly)}
    pr = nx.pagerank(nxg, alpha=alpha, personalization=tp, weight="weight",
                     max_iter=300, tol=1e-10)
    return pct(np.array([pr[e] for e in event_ids]))


#: All non-ML fusions. Every one is DETERMINISTIC — no seed, no training.
NON_ML_FUSIONS = {
    "F1_neighbour_mean": lambda g, a, ids: neighbour_mean(g, a, ids, blend=0.5),
    "F2_neighbour_max": lambda g, a, ids: neighbour_max(g, a, ids, blend=0.5),
    "F3_degree_norm_mass": degree_normalised_mass,
    "F4_khop2_mass": lambda g, a, ids: khop_mass(g, a, ids, hops=2, decay=0.5),
    "F5_anomaly_lift": anomaly_lift,
    "F6_personalized_pr": personalized_pr,
}


# --------------------------------------------------------------------------
# sparsification rules (deterministic)
# --------------------------------------------------------------------------
def sparsify(g, *, keep_fraction: float, rule: str, seed: int = 42):
    """Deterministically keep a fraction of edges under a declared rule.

      random          uniform random deletion (seeded)
      lowest_weight   drop the least informative edges first (IDF x decay)
      host_first      drop `host`-family edges first, then by weight
    """
    from packages.research.graph.corrupt import _clone

    n_keep = int(round(len(g.edges) * keep_fraction))
    if rule == "random":
        rng = np.random.default_rng(seed)
        order = rng.permutation(len(g.edges))
    elif rule == "lowest_weight":
        order = np.argsort([-e.weight for e in g.edges], kind="stable")
    elif rule == "host_first":
        # keep non-host edges first, then the heaviest host edges
        order = np.array(
            sorted(range(len(g.edges)),
                   key=lambda i: (1 if "host" in g.edges[i].edge_type.split("+") else 0,
                                  -g.edges[i].weight))
        )
    else:
        raise KeyError(f"unknown sparsification rule {rule!r}")
    keep = sorted(order[:n_keep].tolist())
    edges = [g.edges[i] for i in keep]
    return _clone(g, edges, f"sparsify:{rule}:{keep_fraction:g}",
                  {"rule": rule, "keep_fraction": keep_fraction, "seed": seed,
                   "edges_before": len(g.edges), "edges_after": len(edges)})


def relation_preserving_rewire(g, *, seed: int = 42):
    """Random rewire that preserves the per-relation edge COUNT exactly.

    A stronger control than plain random rewiring: the relation-type histogram
    survives, so only the pairing is destroyed.
    """
    from packages.research.graph.contract import GraphEdge
    from packages.research.graph.corrupt import _clone

    rng = np.random.default_rng(seed)
    ids = [n.node_id for n in g.nodes]
    out = []
    for e in g.edges:
        while True:
            a = ids[int(rng.integers(len(ids)))]
            b = ids[int(rng.integers(len(ids)))]
            if a != b:
                break
        out.append(GraphEdge(source=a, destination=b, edge_type=e.edge_type,
                             weight=e.weight, timestamp=e.timestamp))
    return _clone(g, out, "relation_preserving_rewire",
                  {"seed": seed, "preserves": "per-relation edge counts + weights"})
