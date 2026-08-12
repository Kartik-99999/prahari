#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 10 — operational metrics for the assembly-v2 candidate.

Every definition here is declared in docs/research/PHASE10_PLAN.md and frozen
before any arm was evaluated. Raw metrics are primary; the cost model in
`cost.py` is a sensitivity analysis only.

WHY DISTRIBUTIONS AND NOT AVERAGES
----------------------------------
Phase 9 showed the candidate roughly doubles incident count. Whether that is
useful separation or harmful fragmentation cannot be read off a count, and it
cannot be read off a mean either: splitting one large dirty incident into
several produces a *worse* mean purity while making every individual incident
more actionable. So purity and size are reported as full distributions, and the
count is interpreted against them.

A NOTE ON "WORKLOAD"
--------------------
These are PROXIES computed from incident structure. No analyst was timed. The
report says "analyst workload proxy" and never "analyst workload".
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np

#: Declared placeholder actor values, imported from the PRODUCTION path so
#: the validator can never drift from the rule it is validating.
from packages.research.assembly.stage1.edges import (  # noqa: E402
    UNKNOWN_ACTOR_TOKENS,
)

KNOWN = "KNOWN"
MISSING = "MISSING"
UNKNOWN = "UNKNOWN"
CONFLICTING = "CONFLICTING"


def actor_state(value) -> str:
    """Classify one actor field. See PHASE10_PLAN.md §4.

    MISSING and UNKNOWN are distinct states because they have different causes
    (absent telemetry vs a placeholder written by a collector), but they carry
    the SAME consequence: neither may ever satisfy "distinct actor".
    """
    if value is None:
        return MISSING
    if isinstance(value, float) and value != value:      # NaN
        return MISSING
    text = str(value).strip()
    if text.lower() in UNKNOWN_ACTOR_TOKENS:
        return UNKNOWN if text else MISSING
    return KNOWN


def known_actor(value) -> str | None:
    """The actor if it is KNOWN, else None. The only accessor the rule may use."""
    return str(value).strip() if actor_state(value) == KNOWN else None


def component_actor_state(values) -> str:
    """State of a set of actor fields — CONFLICTING if >=2 distinct KNOWN actors."""
    known = {known_actor(v) for v in values}
    known.discard(None)
    if len(known) >= 2:
        return CONFLICTING
    if len(known) == 1:
        return KNOWN
    states = {actor_state(v) for v in values}
    return UNKNOWN if UNKNOWN in states else MISSING


# --------------------------------------------------------------------------
def _pct(a: np.ndarray, q: float) -> float:
    return float(np.percentile(a, q)) if a.size else 0.0


@dataclass
class ArmMetrics:
    """Everything Phase 10 measures for one (scenario, arm)."""

    n_incidents: int
    n_events_in_incidents: int
    n_malicious_recovered: int
    n_benign_in_incidents: int
    campaigns_total: int
    campaigns_recovered: int
    size: dict
    purity: dict
    workload: dict
    incidents_zero_malicious: int
    contaminated_incidents: int
    contaminated_events: int

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}


def size_distribution(sizes) -> dict:
    a = np.asarray(sorted(sizes), dtype=float)
    if not a.size:
        return {k: 0 for k in ("min", "median", "mean", "p75", "p90", "p95", "max")}
    return {"min": int(a.min()), "median": float(np.median(a)),
            "mean": round(float(a.mean()), 3), "p75": _pct(a, 75),
            "p90": _pct(a, 90), "p95": _pct(a, 95), "max": int(a.max())}


def purity_distribution(purities) -> dict:
    a = np.asarray(sorted(purities), dtype=float)
    if not a.size:
        return {k: 0.0 for k in ("min", "p10", "p25", "median", "mean", "p75",
                                 "p90", "max", "frac_ge_50", "frac_ge_75",
                                 "frac_ge_90", "frac_eq_100")}
    return {"min": round(float(a.min()), 4), "p10": round(_pct(a, 10), 4),
            "p25": round(_pct(a, 25), 4), "median": round(float(np.median(a)), 4),
            "mean": round(float(a.mean()), 4), "p75": round(_pct(a, 75), 4),
            "p90": round(_pct(a, 90), 4), "max": round(float(a.max()), 4),
            "frac_ge_50": round(float((a >= 0.5).mean()), 4),
            "frac_ge_75": round(float((a >= 0.75).mean()), 4),
            "frac_ge_90": round(float((a >= 0.90).mean()), 4),
            "frac_eq_100": round(float((a >= 1.0).mean()), 4)}


def workload_proxies(incidents, malicious: set, campaign_of: dict) -> dict:
    """W1-W8, exactly as declared. Lower is better throughout.

    A campaign counts as RECOVERED if at least one of its events reaches any
    incident, which is the weakest defensible reading — it makes the denominator
    as large as possible and therefore the workload numbers as favourable as
    possible to every arm equally.
    """
    sizes, n_zero_mal, contam_in_campaign_incidents = [], 0, 0
    recovered_campaigns, mal_recovered, benign_total = set(), 0, 0
    for inc in incidents:
        members = inc["member_event_ids"]
        sizes.append(len(members))
        mal = [e for e in members if e in malicious]
        ben = len(members) - len(mal)
        benign_total += ben
        mal_recovered += len(mal)
        camps = {campaign_of[e] for e in members if e in campaign_of}
        if not mal:
            n_zero_mal += 1
        if camps:
            recovered_campaigns |= camps
            contam_in_campaign_incidents += ben

    n_camp_total = len(set(campaign_of.values()))
    rec = max(1, len(recovered_campaigns))
    a = np.asarray(sizes, dtype=float) if sizes else np.array([0.0])
    return {
        "W1_events_per_campaign_recovered": round(sum(sizes) / rec, 3),
        "W2_incidents_per_campaign_recovered": round(len(incidents) / rec, 3),
        "W3_benign_events_per_malicious_recovered": round(
            benign_total / max(1, mal_recovered), 3),
        "W4_contaminated_events_per_campaign_recovered": round(
            contam_in_campaign_incidents / rec, 3),
        "W5_largest_incident": int(a.max()),
        "W6_median_incident_size": float(np.median(a)),
        "W7_p95_incident_size": _pct(a, 95),
        "W8_incidents_with_zero_malicious": n_zero_mal,
        "campaigns_total": n_camp_total,
        "campaigns_recovered": len(recovered_campaigns),
    }


def arm_metrics(incidents, malicious: set, campaign_of: dict) -> ArmMetrics:
    sizes, purs = [], []
    mal_recovered = benign = contaminated_incidents = contaminated_events = 0
    for inc in incidents:
        members = inc["member_event_ids"]
        m = sum(1 for e in members if e in malicious)
        sizes.append(len(members))
        purs.append(m / len(members) if members else 0.0)
        mal_recovered += m
        benign += len(members) - m
        if m and len(members) - m:
            contaminated_incidents += 1
            contaminated_events += len(members) - m
    w = workload_proxies(incidents, malicious, campaign_of)
    return ArmMetrics(
        n_incidents=len(incidents),
        n_events_in_incidents=sum(sizes),
        n_malicious_recovered=mal_recovered,
        n_benign_in_incidents=benign,
        campaigns_total=w["campaigns_total"],
        campaigns_recovered=w["campaigns_recovered"],
        size=size_distribution(sizes),
        purity=purity_distribution(purs),
        workload=w,
        incidents_zero_malicious=w["W8_incidents_with_zero_malicious"],
        contaminated_incidents=contaminated_incidents,
        contaminated_events=contaminated_events)


def coverage_frontier(incidents, malicious: set, campaign_of: dict,
                      targets=(0.5, 0.7, 0.8, 0.9, 0.95)) -> dict:
    """TABLE 9 — workload to reach a malicious-coverage target (§G).

    Incidents are opened in the order PRAHARÍ ranks them, so this is the cost of
    working the real queue top-down rather than an oracle ordering.
    """
    total_mal = len(malicious)
    out = {}
    for t in targets:
        need = int(np.ceil(t * total_mal))
        seen_mal, seen_ev, n_inc, false_inc, contam = 0, 0, 0, 0, 0
        reached = False
        for inc in incidents:
            members = inc["member_event_ids"]
            m = sum(1 for e in members if e in malicious)
            n_inc += 1
            seen_ev += len(members)
            seen_mal += m
            if m == 0:
                false_inc += 1
            else:
                contam += len(members) - m
            if seen_mal >= need:
                reached = True
                break
        out[f"{t:g}"] = {
            "target": t, "reached": reached,
            "incidents_reviewed": n_inc, "events_reviewed": seen_ev,
            "false_incidents": false_inc, "contamination": contam,
            "malicious_found": seen_mal,
            "precision": round(seen_mal / max(1, seen_ev), 5),
        }
    return out


def tradeoff(base: ArmMetrics, cand: ArmMetrics) -> dict:
    """TABLE 10 — contamination reduction bought per additional incident (§F)."""
    d_inc = cand.n_incidents - base.n_incidents
    d_ci = base.contaminated_incidents - cand.contaminated_incidents
    d_ce = base.contaminated_events - cand.contaminated_events
    return {
        "delta_incidents": d_inc,
        "delta_contaminated_incidents": -(cand.contaminated_incidents
                                          - base.contaminated_incidents),
        "delta_contaminated_events": d_ce,
        "delta_mean_purity": round(cand.purity["mean"] - base.purity["mean"], 4),
        "delta_campaigns_recovered": cand.campaigns_recovered - base.campaigns_recovered,
        "contaminated_incidents_prevented_per_added_incident": (
            round(d_ci / d_inc, 4) if d_inc > 0 else None),
        "contaminated_events_removed_per_added_incident": (
            round(d_ce / d_inc, 3) if d_inc > 0 else None),
        "added_incidents_per_contaminated_incident_prevented": (
            round(d_inc / d_ci, 3) if d_ci > 0 else None),
    }


#: The four dominance axes, declared in PHASE10_PLAN.md §6. Each entry is
#: (metric accessor, "higher_is_better").
DOMINANCE_AXES = (
    ("campaigns_recovered", True),
    ("contaminated_events", False),
    ("W1_events_per_campaign_recovered", False),
    ("W2_incidents_per_campaign_recovered", False),
    ("purity_mean", True),
)


def _axis(m: ArmMetrics, name: str) -> float:
    if name == "purity_mean":
        return m.purity["mean"]
    if name in m.workload:
        return m.workload[name]
    return getattr(m, name)


def dominates(x: ArmMetrics, y: ArmMetrics) -> dict:
    """Does arm X Pareto-dominate arm Y? (§Q, declared before evaluation.)"""
    no_worse, strictly_better, detail = True, False, {}
    for name, higher_better in DOMINANCE_AXES:
        xv, yv = _axis(x, name), _axis(y, name)
        better = (xv > yv) if higher_better else (xv < yv)
        worse = (xv < yv) if higher_better else (xv > yv)
        detail[name] = {"x": xv, "y": yv,
                        "verdict": "better" if better else
                                   "worse" if worse else "equal"}
        if worse:
            no_worse = False
        if better:
            strictly_better = True
    return {"dominates": bool(no_worse and strictly_better),
            "no_worse_on_all": no_worse,
            "strictly_better_somewhere": strictly_better,
            "axes": detail}
