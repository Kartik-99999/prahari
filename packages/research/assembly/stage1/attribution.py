#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 9 — stage-1 cross-campaign attribution.

ANALYSIS ONLY. Everything here reads ground-truth campaign ids, which is why it
is deliberately kept in a SEPARATE module from `edges.py`: nothing in this file
is reachable from graph construction, and a test asserts the assembler never
imports it.

The question this answers is counterfactual, not predictive — "which edges are
responsible for these two campaigns becoming one component?" — and a
counterfactual needs the labels to be posed at all.
"""

from __future__ import annotations

from collections import Counter, defaultdict

import networkx as nx


def cross_campaign_edges(graph: nx.Graph, campaign_of: dict[str, str],
                         records=None) -> list:
    """Edges whose endpoints belong to DIFFERENT ground-truth campaigns."""
    by_pair = {}
    if records:
        by_pair = {(r.event_a, r.event_b): r for r in records}
    out = []
    for u, v in graph.edges():
        cu, cv = campaign_of.get(u), campaign_of.get(v)
        if cu and cv and cu != cv:
            key = (u, v) if u < v else (v, u)
            out.append({"a": u, "b": v, "campaign_a": cu, "campaign_b": cv,
                        "record": by_pair.get(key)})
    return out


def first_cross_campaign_edge(graph, campaign_of, ts, records=None) -> dict | None:
    """FIRST_CROSS_CAMPAIGN_EDGE (§E): earliest edge joining two campaigns.

    Ordered by the earlier endpoint's timestamp, then by event id, so it is
    deterministic even when several edges share a timestamp.
    """
    edges = cross_campaign_edges(graph, campaign_of, records)
    if not edges:
        return None
    edges.sort(key=lambda e: (min(ts[e["a"]], ts[e["b"]]),
                              max(ts[e["a"]], ts[e["b"]]),
                              sorted((e["a"], e["b"]))))
    e = edges[0]
    r = e["record"]
    return {
        "event_a": e["a"], "event_b": e["b"],
        "campaign_a": e["campaign_a"], "campaign_b": e["campaign_b"],
        "timestamp_a": str(ts[e["a"]]), "timestamp_b": str(ts[e["b"]]),
        "timestamp_gap_hours": (r.timestamp_gap_hours if r else None),
        "shared_kinds": (list(r.shared_kinds) if r else None),
        "shared_host": (list(r.shared_host) if r else None),
        "shared_user": (r.shared_user if r else None),
        "similarity_score": (r.similarity_score if r else None),
        "threshold": (r.threshold if r else None),
        "category": (r.category if r else None),
        "edge_reason": (r.edge_reason if r else None),
        "individually_legal": True,
        "individually_legal_note": (
            "the edge satisfies every stage-1 constraint: shared active-kind "
            "entity, gap within WINDOW, entity under MAX_ENTITY_EVENTS, "
            "weight > 0. No rule it could violate exists."),
    }


def edge_cut(graph: nx.Graph, campaign_of: dict[str, str],
             campaign_a: str, campaign_b: str) -> dict:
    """Minimum stage-1 edge set whose removal separates two campaigns (§F).

    Real edges are given unit capacity and the super-source/sink links infinite
    capacity, so the cut can only ever consist of REAL edges. An earlier version
    filtered source links out of the result after the fact, which silently
    under-reported the cut; the guard below makes that failure loud instead.
    """
    a_nodes = [e for e, c in campaign_of.items() if c == campaign_a and e in graph]
    b_nodes = [e for e, c in campaign_of.items() if c == campaign_b and e in graph]
    if not a_nodes or not b_nodes:
        return {"separable": False, "reason": "a campaign has no selected events"}

    h = nx.Graph()
    for u, v in graph.edges():
        h.add_edge(u, v, capacity=1.0)
    src, dst = "__A__", "__B__"
    INF = float("inf")
    for n in a_nodes:
        h.add_edge(src, n, capacity=INF)
    for n in b_nodes:
        h.add_edge(dst, n, capacity=INF)
    if not nx.has_path(h, src, dst):
        return {"separable": True, "already_separate": True, "n_cut_edges": 0,
                "cut_edges": []}

    cut_value, (side_a, _side_b) = nx.minimum_cut(h, src, dst, capacity="capacity")
    cut = []
    for u, v in graph.edges():
        if (u in side_a) != (v in side_a):
            cut.append(tuple(sorted((u, v))))
    if cut_value == INF or len(cut) != int(round(cut_value)):
        return {"separable": True, "already_separate": False,
                "n_cut_edges": len(cut), "cut_edges": sorted(cut),
                "cut_value": (None if cut_value == INF else cut_value),
                "note": ("min-cut value and enumerated cut disagree, or the two "
                         "campaigns share an event and are inseparable by edge "
                         "removal alone")}
    return {"separable": True, "already_separate": False,
            "n_cut_edges": len(cut), "cut_edges": sorted(cut),
            "cut_value": cut_value}


def describe_cut(cut_edges, records) -> dict:
    """Category breakdown of a cut, and whether one edge or entity dominates."""
    by_pair = {(r.event_a, r.event_b): r for r in records}
    cats, ents = Counter(), Counter()
    for a, b in cut_edges:
        r = by_pair.get((a, b)) or by_pair.get((b, a))
        if not r:
            continue
        cats[r.category] += 1
        for h in r.shared_host:
            ents[("host", h)] += 1
        for x in r.shared_network:
            ents[("extip", x)] += 1
        if r.shared_user:
            ents[("user", r.shared_user)] += 1
    dominant = ents.most_common(1)[0] if ents else None
    return {
        "n_cut_edges": len(cut_edges),
        "categories": dict(cats),
        "entities": {f"{k}:{v}": c for (k, v), c in ents.most_common(8)},
        "single_edge_dominates": len(cut_edges) == 1,
        "dominant_entity": (f"{dominant[0][0]}:{dominant[0][1]}" if dominant else None),
        "dominant_entity_share": (
            round(dominant[1] / max(1, len(cut_edges)), 4) if dominant else None),
    }


def hub_analysis(graph: nx.Graph, campaign_of: dict[str, str], entities: dict,
                 records=None, top: int = 8) -> dict:
    """Degree structure, and which entities carry cross-campaign connectivity (§G)."""
    degs = sorted((d for _, d in graph.degree()), reverse=True)
    if not degs:
        return {"n_nodes": 0}
    mid = len(degs) // 2
    median = degs[mid] if len(degs) % 2 else (degs[mid - 1] + degs[mid]) / 2

    # events through which >1 campaign passes
    multi = []
    for n in graph.nodes():
        camps = {campaign_of[m] for m in graph.neighbors(n) if m in campaign_of}
        if n in campaign_of:
            camps.add(campaign_of[n])
        if len(camps) > 1:
            multi.append({"event_id": n, "degree": graph.degree(n),
                          "campaigns": sorted(camps),
                          "is_malicious": n in campaign_of})

    ent_cross = Counter()
    if records:
        for r in records:
            cu, cv = campaign_of.get(r.event_a), campaign_of.get(r.event_b)
            if cu and cv and cu != cv:
                for h in r.shared_host:
                    ent_cross[f"host:{h}"] += 1
                for x in r.shared_network:
                    ent_cross[f"extip:{x}"] += 1
                if r.shared_user:
                    ent_cross[f"user:{r.shared_user}"] += 1

    multi.sort(key=lambda m: (-m["degree"], m["event_id"]))
    return {
        "n_nodes": graph.number_of_nodes(),
        "n_edges": graph.number_of_edges(),
        "density": round(nx.density(graph), 6),
        "max_degree": degs[0],
        "median_degree": median,
        "mean_degree": round(sum(degs) / len(degs), 3),
        "p95_degree": degs[max(0, int(0.05 * len(degs)) - 1)],
        "n_events_bridging_campaigns": len(multi),
        "n_benign_events_bridging_campaigns": sum(
            1 for m in multi if not m["is_malicious"]),
        "top_bridging_events": multi[:top],
        "entities_carrying_cross_campaign_edges": dict(ent_cross.most_common(top)),
    }


def campaign_edge_summary(graph, campaign_of, records=None) -> dict:
    """Edge counts split by campaign relationship — the headline stage-1 metric."""
    by_pair = {(r.event_a, r.event_b): r for r in records} if records else {}
    intra = cross = benign = 0
    cross_cats, intra_cats = Counter(), Counter()
    for u, v in graph.edges():
        cu, cv = campaign_of.get(u), campaign_of.get(v)
        r = by_pair.get((u, v)) or by_pair.get((v, u))
        cat = r.category if r else "UNKNOWN"
        if cu and cv and cu != cv:
            cross += 1
            cross_cats[cat] += 1
        elif cu and cv:
            intra += 1
            intra_cats[cat] += 1
        else:
            benign += 1
    total = graph.number_of_edges()
    return {
        "n_edges": total,
        "intra_campaign_edges": intra,
        "cross_campaign_edges": cross,
        "edges_touching_benign": benign,
        "cross_campaign_edge_rate": round(cross / max(1, total), 6),
        "cross_campaign_categories": dict(cross_cats),
        "intra_campaign_categories": dict(intra_cats),
    }
