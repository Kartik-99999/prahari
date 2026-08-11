#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 7 — WHY two campaigns end up in one incident.

Phase 6 established that assembly reads `fused_score` at exactly one line (the
TAU threshold), so fusion's only channel into incidents is WHICH events are
selected. That makes "did the campaigns merge?" a question about the assembly
mechanism, not about the scorer — and this module reconstructs the mechanism
step by step instead of inferring it from the outcome.

`services.graph.incidents.assemble` merges in TWO stages:

  1. connected components of the similarity graph, restricted to selected events
     — no temporal constraint applies WITHIN a component;
  2. a meta-graph over those components, joining any two that share a KEY_KIND
     entity (host / extip) AND whose time intervals are within CAMPAIGN_WINDOW.

Stage 2 is a CONNECTED-COMPONENT operation, so two campaigns can be joined by a
CHAIN of intermediate components even when no single pair of their own
components satisfies the window. A component holding nothing but benign
false positives is a perfectly good link in that chain. This module reports the
shortest such path, which is what distinguishes "the campaigns are genuinely
close in time" from "one benign event bridged them".
"""

from __future__ import annotations

import networkx as nx


def component_meta(selected: set[str], sim_graph, entities: dict, ts: dict,
                   campaign_of: dict[str, str], key_kinds: set[str]) -> list[dict]:
    """Stage-1 components, annotated exactly as `assemble` annotates them."""
    out = []
    for comp in nx.connected_components(sim_graph.subgraph(selected)):
        comp = set(comp)
        kents: set = set()
        for e in comp:
            kents |= {x for x in entities[e] if x[0] in key_kinds}
        times = [ts[e] for e in comp]
        out.append({
            "events": comp,
            "key_entities": kents,
            "lo": min(times),
            "hi": max(times),
            "campaigns": {campaign_of[e] for e in comp if e in campaign_of},
            "n_events": len(comp),
            "n_malicious": sum(1 for e in comp if e in campaign_of),
        })
    return out


def meta_graph(meta: list[dict], gap_fn, window) -> nx.Graph:
    """Stage-2 meta graph, using the FROZEN gap function and window."""
    g = nx.Graph()
    g.add_nodes_from(range(len(meta)))
    for i in range(len(meta)):
        for j in range(i + 1, len(meta)):
            a, b = meta[i], meta[j]
            if a["key_entities"] & b["key_entities"] and \
                    gap_fn(a["lo"], a["hi"], b["lo"], b["hi"]) <= window:
                g.add_edge(i, j)
    return g


def explain_merges(meta: list[dict], g: nx.Graph) -> dict:
    """For every incident holding >1 campaign, WHY it holds more than one.

    Three mechanisms are distinguished, because they have different fixes:

      stage1_mixed   a single similarity component already contains both
                     campaigns. CAMPAIGN_WINDOW is never consulted for events
                     inside one component, so no temporal separation can undo
                     this; only the similarity graph could.
      direct         two single-campaign components met the window directly —
                     the campaigns really are close enough in time.
      bridged        the campaigns' own components did NOT satisfy the window,
                     but a CHAIN of intermediate components joined them. When a
                     link in that chain is benign-only, a false positive is what
                     merged two campaigns the window would have kept apart.
    """
    merged = []
    stage1_mixed_total = 0
    for group in nx.connected_components(g):
        camps = {c for i in group for c in meta[i]["campaigns"]}
        if len(camps) < 2:
            continue
        mixed = [i for i in group if len(meta[i]["campaigns"]) > 1]
        stage1_mixed_total += len(mixed)
        by_c = {}
        for i in group:
            if len(meta[i]["campaigns"]) == 1:
                by_c.setdefault(next(iter(meta[i]["campaigns"])), []).append(i)
        benign_only = [i for i in group if not meta[i]["campaigns"]]
        entry = {
            "campaigns": sorted(camps),
            "n_components": len(group),
            "n_benign_only_components": len(benign_only),
            "n_stage1_mixed_components": len(mixed),
            "stage1_mixed": bool(mixed),
            "paths": [],
        }
        names = sorted(by_c)
        for a in range(len(names)):
            for b in range(a + 1, len(names)):
                ia, ib = by_c[names[a]][0], by_c[names[b]][0]
                try:
                    path = nx.shortest_path(g, ia, ib)
                except nx.NetworkXNoPath:  # pragma: no cover - same group
                    continue
                hops = [{
                    "n_events": meta[i]["n_events"],
                    "n_malicious": meta[i]["n_malicious"],
                    "campaigns": sorted(meta[i]["campaigns"]) or None,
                    "lo": str(meta[i]["lo"]), "hi": str(meta[i]["hi"]),
                } for i in path]
                inner = hops[1:-1]
                bridges = [h for h in inner if h["campaigns"] is None]
                mech = ("direct" if len(path) == 2 else
                        "bridged_by_benign" if bridges else
                        "chained_via_campaign_components")
                entry["paths"].append({
                    "between": [names[a], names[b]],
                    "path_length": len(path),
                    "mechanism": mech,
                    "bridge_components": len(bridges),
                    "smallest_bridge_events": (
                        min((h["n_events"] for h in bridges), default=None)),
                    "hops": hops,
                })
        merged.append(entry)

    mechs = {p["mechanism"] for m in merged for p in m["paths"]}
    bridged = "bridged_by_benign" in mechs
    if not merged:
        interp = "no incident contained more than one campaign"
    elif stage1_mixed_total:
        interp = ("at least one SIMILARITY COMPONENT already contained both "
                  "campaigns, so the campaign window was never consulted — no "
                  "amount of temporal separation could have split them")
    elif bridged:
        interp = ("at least one cross-campaign merge was caused by an "
                  "intermediate BENIGN-ONLY component: a false positive bridged "
                  "two campaigns the campaign window would have kept apart")
    elif "chained_via_campaign_components" in mechs:
        interp = ("the campaigns were joined through a chain of their own "
                  "components; each hop satisfied the window, so the campaigns "
                  "are effectively within merge range despite the nominal offset")
    else:
        interp = ("every cross-campaign merge joined the campaigns' own "
                  "components directly within the campaign window")

    return {
        "n_merged_incidents": len(merged),
        "merged": merged,
        "n_stage1_mixed_components": stage1_mixed_total,
        "mechanisms": sorted(mechs),
        "any_merge_caused_by_benign_bridge": bridged,
        "interpretation": interp,
    }
