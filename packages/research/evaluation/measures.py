#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 13 — the pre-registered measurements.

Every metric here is named in experiments/phase13_preregistration.yaml, which
was locked in Phase 12. Nothing is added, and ROC-AUC does not appear at all —
the pre-registration bars it from being a headline and this is an assembly
experiment, so it has no role.

Ground truth enters ONLY here, after assembly has produced its answer.
"""

from __future__ import annotations

from datetime import timedelta

import numpy as np

CAMPAIGN_WINDOW = timedelta(days=30)

PURE = "PURE"
MIXED = "MIXED"
BENIGN = "BENIGN"


# --------------------------------------------------------------------------
# structural (TABLES 5-8)
# --------------------------------------------------------------------------
def structural(run, campaign_of: dict) -> dict:
    """OP1-OP4 counts and cross-campaign attribution, including the first edge."""
    ts = run["inputs"].ts

    def cross(e):
        ca, cb = campaign_of.get(e["a"]), campaign_of.get(e["b"])
        return bool(ca and cb and ca != cb)

    op1_cross = [e for e in run["op1_edges"] if cross(e)]
    op1_cross.sort(key=lambda e: (min(ts[e["a"]], ts[e["b"]]), e["a"], e["b"]))

    def comp_camps(c):
        return {campaign_of[e] for e in c.events if e in campaign_of}

    op2_mixed = [c for c in run["op2_components"] if len(comp_camps(c)) > 1]
    op4_mixed = [c for c in run["op4_components"] if len(comp_camps(c)) > 1]

    op3_cross = 0
    for _gap, i, j in run["op3_pairs"]:
        a, b = run["op2_components"][i], run["op2_components"][j]
        if comp_camps(a) and comp_camps(b) and comp_camps(a) != comp_camps(b):
            op3_cross += 1

    def spans(cs):
        return [round(c.span().total_seconds() / 86400.0, 4) for c in cs]

    first = None
    if op1_cross:
        e = op1_cross[0]
        first = {"event_a": e["a"], "event_b": e["b"],
                 "campaign_a": campaign_of.get(e["a"]),
                 "campaign_b": campaign_of.get(e["b"]),
                 "gap_hours": e["gap_hours"], "shared": e["shared"],
                 "kinds": e["kinds"], "weight": e["weight"],
                 "edge_reason": "shared " + ", ".join(
                     f"{k}={v}" for k, v in e["shared"]),
                 "category": ("E2_host_only" if e["kinds"] == ["host"]
                              else "E5_multiple_kinds" if len(e["kinds"]) > 1
                              else f"E_{e['kinds'][0]}_only"),
                 "bridge_entity": e["shared"][0] if e["shared"] else None}

    return {
        "op1_edges": len(run["op1_edges"]),
        "op1_cross_campaign_edges": len(op1_cross),
        "op1_suppressed": len(run["op1_suppressed"]),
        "op2_components": len(run["op2_components"]),
        "op2_mixed_components": len(op2_mixed),
        "op2_max_span_days": max(spans(run["op2_components"]), default=0.0),
        "op3_pairs": len(run["op3_pairs"]),
        "op3_cross_campaign_pairs": op3_cross,
        "op4_components": len(run["op4_components"]),
        "op4_mixed_components": len(op4_mixed),
        "op4_max_span_days": max(spans(run["op4_components"]), default=0.0),
        "first_cross_campaign_edge": first,
    }


# --------------------------------------------------------------------------
# temporal integrity (TABLE 9)
# --------------------------------------------------------------------------
def temporal(run) -> dict:
    ts = run["inputs"].ts
    durs = []
    for inc in run["incidents"]:
        t = [ts[e] for e in inc["member_event_ids"]]
        durs.append((max(t) - min(t)).total_seconds() / 86400.0)
    a = np.asarray(durs) if durs else np.array([0.0])
    limit = CAMPAIGN_WINDOW.total_seconds() / 86400.0
    viol = [d for d in durs if d > limit]
    return {
        "n_incidents": len(durs),
        "max_span_violations": len(viol),
        "max_violation_days": round(max(viol), 4) if viol else 0.0,
        "median_duration_days": round(float(np.median(a)), 4),
        "p95_duration_days": round(float(np.percentile(a, 95)), 4),
        "max_duration_days": round(float(a.max()), 4),
    }


# --------------------------------------------------------------------------
# campaign integrity (TABLES 10-13)
# --------------------------------------------------------------------------
def classify_incident(members, campaign_of: dict) -> str:
    camps = {campaign_of[e] for e in members if e in campaign_of}
    if not camps:
        return BENIGN
    return PURE if len(camps) == 1 else MIXED


def campaign(run, campaign_of: dict, malicious: set) -> dict:
    """Recall, fragmentation, merging and contamination — all pre-registered."""
    counts = {PURE: 0, MIXED: 0, BENIGN: 0}
    per = {c: {"events": 0, "recovered": 0, "incidents": 0}
           for c in set(campaign_of.values())}
    for c in per:
        per[c]["events"] = sum(1 for v in campaign_of.values() if v == c)

    mixed_events = contaminated = 0
    for inc in run["incidents"]:
        members = inc["member_event_ids"]
        kind = classify_incident(members, campaign_of)
        counts[kind] += 1
        camps = {campaign_of[e] for e in members if e in campaign_of}
        mal = [e for e in members if e in malicious]
        if kind == MIXED:
            mixed_events += len(mal)
        if camps:
            contaminated += len(members) - len(mal)
        for c in camps:
            per[c]["recovered"] += sum(1 for e in members
                                       if campaign_of.get(e) == c)
            per[c]["incidents"] += 1

    for c, v in per.items():
        v["recall"] = round(v["recovered"] / max(1, v["events"]), 5)
        v["fragmentation"] = v["incidents"]
    n_pairs = len(per) * (len(per) - 1) // 2
    return {
        "pure_incidents": counts[PURE], "mixed_incidents": counts[MIXED],
        "benign_incidents": counts[BENIGN],
        "mixed_campaign_events": mixed_events,
        "cross_campaign_contamination": contaminated,
        "per_campaign": per,
        "campaign_recall": round(
            sum(v["recovered"] for v in per.values())
            / max(1, sum(v["events"] for v in per.values())), 5),
        "mean_fragmentation": round(float(np.mean(
            [v["fragmentation"] for v in per.values()])), 4) if per else 0.0,
        "merging_rate": round(counts[MIXED] / max(1, len(run["incidents"])), 5),
        "campaign_separation": round(1.0 - (counts[MIXED] / max(1, n_pairs)), 5)
        if n_pairs else 1.0,
    }


# --------------------------------------------------------------------------
# purity and size (TABLES 14-15)
# --------------------------------------------------------------------------
def purity(run, malicious: set) -> dict:
    ps, sizes = [], []
    for inc in run["incidents"]:
        m = inc["member_event_ids"]
        sizes.append(len(m))
        ps.append(sum(1 for e in m if e in malicious) / len(m))
    a = np.asarray(ps) if ps else np.array([0.0])
    s = np.asarray(sizes) if sizes else np.array([0.0])
    return {
        "purity": {
            "mean": round(float(a.mean()), 4),
            "median": round(float(np.median(a)), 4),
            "p25": round(float(np.percentile(a, 25)), 4),
            "p75": round(float(np.percentile(a, 75)), 4),
            "p90": round(float(np.percentile(a, 90)), 4),
            "min": round(float(a.min()), 4), "max": round(float(a.max()), 4),
            "frac_ge_50": round(float((a >= 0.5).mean()), 4),
            "frac_ge_75": round(float((a >= 0.75).mean()), 4),
            "frac_ge_90": round(float((a >= 0.90).mean()), 4),
            "frac_eq_100": round(float((a >= 1.0).mean()), 4)},
        "size": {
            "min": int(s.min()), "median": float(np.median(s)),
            "mean": round(float(s.mean()), 3),
            "p90": float(np.percentile(s, 90)),
            "p95": float(np.percentile(s, 95)), "max": int(s.max())},
    }


def workload(run, malicious: set, campaign_of: dict) -> dict:
    n_inc = len(run["incidents"])
    ev = sum(len(i["member_event_ids"]) for i in run["incidents"])
    rec = {campaign_of[e] for i in run["incidents"]
           for e in i["member_event_ids"] if e in campaign_of}
    mal = sum(1 for i in run["incidents"]
              for e in i["member_event_ids"] if e in malicious)
    return {
        "incidents_reviewed": n_inc, "events_reviewed": ev,
        "campaigns_recovered": len(rec),
        "events_per_campaign_recovered": round(ev / max(1, len(rec)), 3),
        "incidents_per_campaign_recovered": round(n_inc / max(1, len(rec)), 3),
        "malicious_events_recovered": mal,
        "benign_events_reviewed": ev - mal,
    }


def coverage_frontier(run, malicious: set, campaign_of: dict,
                      targets=(0.5, 0.7, 0.8, 0.9, 0.95)) -> dict:
    """TABLE 16 — campaign coverage vs review cost, walking the ranked queue."""
    total = len(malicious)
    out = {}
    for t in targets:
        need = int(np.ceil(t * total))
        seen_mal = seen_ev = n_inc = bad = contam = 0
        reached = False
        for inc in run["incidents"]:
            m = inc["member_event_ids"]
            mal = sum(1 for e in m if e in malicious)
            n_inc += 1
            seen_ev += len(m)
            seen_mal += mal
            kind = classify_incident(m, campaign_of)
            if kind in (BENIGN, MIXED):
                bad += 1
            if mal:
                contam += len(m) - mal
            if seen_mal >= need:
                reached = True
                break
        out[f"{t:g}"] = {
            "target": t, "reached": reached, "incidents_reviewed": n_inc,
            "events_reviewed": seen_ev, "false_or_mixed_incidents": bad,
            "contaminated_events": contam,
            "purity": round(seen_mal / max(1, seen_ev), 5)}
    return out


# --------------------------------------------------------------------------
# Pareto (TABLE 17) — declared axes, no composite score
# --------------------------------------------------------------------------
PARETO_AXES = (
    ("campaign_recall", True),
    ("cross_campaign_contamination", False),
    ("incidents_reviewed", False),
    ("events_reviewed", False),
    ("purity_mean", True),
)


def pareto_vector(camp: dict, work: dict, pur: dict) -> dict:
    return {
        "campaign_recall": camp["campaign_recall"],
        "cross_campaign_contamination": camp["cross_campaign_contamination"],
        "incidents_reviewed": work["incidents_reviewed"],
        "events_reviewed": work["events_reviewed"],
        "purity_mean": pur["purity"]["mean"],
    }


def dominates(x: dict, y: dict) -> dict:
    no_worse, better, detail = True, False, {}
    for name, higher in PARETO_AXES:
        xv, yv = x[name], y[name]
        is_better = (xv > yv) if higher else (xv < yv)
        is_worse = (xv < yv) if higher else (xv > yv)
        detail[name] = "better" if is_better else "worse" if is_worse else "equal"
        no_worse &= not is_worse
        better |= is_better
    return {"dominates": bool(no_worse and better), "axes": detail}


def pareto_status(vectors: dict) -> dict:
    """DOMINATED / NON-DOMINATED / INCOMPARABLE per arm. No winner is manufactured."""
    out = {}
    for a in vectors:
        dominated_by = [b for b in vectors
                        if b != a and dominates(vectors[b], vectors[a])["dominates"]]
        out[a] = {
            "status": "DOMINATED" if dominated_by else "NON_DOMINATED",
            "dominated_by": dominated_by,
        }
    if all(v["status"] == "NON_DOMINATED" for v in out.values()) and len(out) > 1:
        for v in out.values():
            v["note"] = "no arm dominates any other; the arms are INCOMPARABLE"
    return out


def tradeoff(base: dict, cand: dict) -> dict:
    """TABLE — contamination prevented vs incidents added. Both directions."""
    d_inc = cand["work"]["incidents_reviewed"] - base["work"]["incidents_reviewed"]
    d_ce = (base["camp"]["cross_campaign_contamination"]
            - cand["camp"]["cross_campaign_contamination"])
    d_ci = base["camp"]["mixed_incidents"] - cand["camp"]["mixed_incidents"]
    return {
        "additional_incidents": d_inc,
        "contaminated_events_prevented": d_ce,
        "mixed_incidents_prevented": d_ci,
        "contaminated_events_per_added_incident": (
            round(d_ce / d_inc, 4) if d_inc > 0 else None),
        "mixed_incidents_per_added_incident": (
            round(d_ci / d_inc, 4) if d_inc > 0 else None),
        "campaign_recall_delta": round(
            cand["camp"]["campaign_recall"] - base["camp"]["campaign_recall"], 5),
    }
