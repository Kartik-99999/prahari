#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 15 — incident provenance and merge auditability.

An incident an analyst cannot trace back to source events, and to the reason each
merge happened, is not usable in an investigation. This module produces that
record from the assembly run itself rather than reconstructing it afterwards, so
the explanation cannot drift from what actually occurred.

NO OPAQUE EXPLANATION LAYER. Every reason here is the literal rule that fired:
a shared entity, a temporal gap, an actor relationship, a contract decision.
"""

from __future__ import annotations

from datetime import timedelta


def incident_manifest(corpus, run, arm, code_revision: str) -> dict:
    """TABLE 13 — every incident traced to events, entities, actors and policy."""
    ts = run["inputs"].ts
    ents = run["inputs"].entities
    actors = run["inputs"].user_of
    out = []
    for inc in run["incidents"]:
        members = sorted(inc["member_event_ids"])
        times = [ts[e] for e in members]
        entity_set = sorted({f"{k}:{v}" for e in members for k, v in ents[e]})
        actor_set = sorted({a for a in (actors.get(e) for e in members) if a})
        out.append({
            "incident_id": inc.get("id", f"INC-{len(out) + 1:03d}"),
            "source_events": members,
            "n_events": len(members),
            "first_seen": min(times).isoformat(),
            "last_seen": max(times).isoformat(),
            "span_days": round((max(times) - min(times)).total_seconds() / 86400.0, 4),
            "source_entities": entity_set,
            "source_actors": actor_set or ["<none known>"],
            "actor_state": ("CONFLICTING" if len(actor_set) > 1
                            else "KNOWN" if actor_set else "MISSING_OR_UNKNOWN"),
            "assembly_policy": {
                "arm": arm.name,
                "stage1_rule": arm.stage1_rule or "current",
                "stage2_contract": arm.contract or "unbounded_transitive_closure",
                "op3_guard": arm.op3,
            },
            "assembly_version": "phase8-c1 + phase9-actor-infra (frozen)",
            "code_revision": code_revision,
        })
    return {"corpus_id": corpus.corpus_id, "arm": arm.name, "incidents": out}


def merge_audit(run, arm, window_days: int = 30) -> dict:
    """TABLE — why each merge happened, and why candidate merges were refused.

    OP1 edges carry their shared entities and gap; OP3 pairs carry the component
    intervals. Refusals are recorded where the harness observed them, because "we
    did not merge" is as much a decision as "we merged".
    """
    ts = run["inputs"].ts
    accepted, refused = [], []

    for e in run["op1_edges"]:
        accepted.append({
            "operation": "OP1_similarity_edge",
            "event_a": e["a"], "event_b": e["b"],
            "relationship": "shared entity within WINDOW",
            "shared": [f"{k}:{v}" for k, v in e["shared"]],
            "temporal_gap_hours": e["gap_hours"],
            "actor_relationship": _actor_rel(run, e["a"], e["b"]),
            "decision": "MERGE",
        })
    for e in run["op1_suppressed"]:
        refused.append({
            "operation": "OP1_similarity_edge",
            "event_a": e["a"], "event_b": e["b"],
            "relationship": "shared entity within WINDOW",
            "shared": [f"{k}:{v}" for k, v in e["shared"]],
            "temporal_gap_hours": e["gap_hours"],
            "actor_relationship": _actor_rel(run, e["a"], e["b"]),
            "decision": "REFUSED",
            "reason": e["suppressed_by"],
        })

    comps = run["op2_components"]
    for gap, i, j in run["op3_pairs"]:
        a, b = comps[i], comps[j]
        accepted.append({
            "operation": "OP3_meta_merge",
            "component_a": list(a.events)[:4], "component_b": list(b.events)[:4],
            "relationship": "shared KEY_KIND entity",
            "shared": sorted(f"{k}:{v}" for k, v in (a.key_entities & b.key_entities)),
            "temporal_gap_days": round(gap.total_seconds() / 86400.0, 4),
            "actor_relationship": "component-level",
            "decision": "MERGE_CANDIDATE",
        })

    if arm.contract:
        for c in run["op4_components"]:
            span = c.span()
            if span > timedelta(days=window_days):
                refused.append({
                    "operation": "C1_contract",
                    "component": list(c.events)[:4],
                    "relationship": "resulting union span",
                    "temporal_gap_days": round(span.total_seconds() / 86400.0, 4),
                    "decision": "WOULD_VIOLATE_MAX_SPAN",
                    "reason": "component exceeds MAX_SPAN",
                })
    return {"arm": arm.name, "n_accepted": len(accepted), "n_refused": len(refused),
            "accepted": accepted[:80], "refused": refused[:80],
            "explanation_kind": "literal rule that fired; no ML explanation layer"}


def _actor_rel(run, a, b) -> str:
    ua, ub = run["inputs"].user_of.get(a), run["inputs"].user_of.get(b)
    if ua and ub:
        return "same_actor" if ua == ub else "different_known_actors"
    if ua or ub:
        return "one_actor_unknown_or_missing"
    return "both_actors_unknown_or_missing"


def traceability(manifest, corpus) -> dict:
    """Can every incident be resolved back to real source events?"""
    known = {e.event_id for e in corpus.events}
    bad = []
    for inc in manifest["incidents"]:
        unknown = [e for e in inc["source_events"] if e not in known]
        if unknown or not inc["assembly_policy"] or not inc["code_revision"]:
            bad.append(inc["incident_id"])
    return {"n_incidents": len(manifest["incidents"]),
            "untraceable": bad, "fully_traceable": not bad}
