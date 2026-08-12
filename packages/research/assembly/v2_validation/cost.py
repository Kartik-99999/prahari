#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 10 — synthetic SOC cost model (SENSITIVITY ONLY).

This is deliberately subordinate to the raw metrics. A single cost number can be
made to favour any arm by choosing the weights, so four regimes spanning
plausible SOC economics are declared in docs/research/PHASE10_PLAN.md and ALL of
them are reported. If the arms rank differently across regimes, that
disagreement is the finding — it means the choice is a policy decision, not an
empirical one.

No regime may be added or retuned after seeing results.
"""

from __future__ import annotations

#: Declared in PHASE10_PLAN.md §7 before any arm was evaluated.
REGIMES = {
    "R1_event_heavy": {"c_ev": 1.0, "c_inc": 5.0, "c_contam": 0.0, "c_miss": 500.0,
                       "reading": "reviewing individual events dominates"},
    "R2_incident_heavy": {"c_ev": 0.1, "c_inc": 50.0, "c_contam": 0.0, "c_miss": 500.0,
                          "reading": "context-switching between incidents dominates"},
    "R3_contamination_averse": {"c_ev": 0.5, "c_inc": 10.0, "c_contam": 25.0,
                                "c_miss": 500.0,
                                "reading": "dirty incidents are expensive to work"},
    "R4_miss_averse": {"c_ev": 0.5, "c_inc": 10.0, "c_contam": 5.0, "c_miss": 5000.0,
                       "reading": "a missed campaign dwarfs every triage cost"},
}


def cost_of(metrics, regime: str) -> float:
    """cost = c_ev*events + c_inc*incidents + c_contam*dirty + c_miss*missed."""
    r = REGIMES[regime]
    missed = max(0, metrics.campaigns_total - metrics.campaigns_recovered)
    return round(
        r["c_ev"] * metrics.n_events_in_incidents
        + r["c_inc"] * metrics.n_incidents
        + r["c_contam"] * metrics.contaminated_incidents
        + r["c_miss"] * missed, 3)


def sensitivity(by_arm: dict) -> dict:
    """Cost per arm under every regime, plus the winner in each.

    `by_arm` maps arm name -> ArmMetrics.
    """
    out = {}
    for regime in REGIMES:
        costs = {arm: cost_of(m, regime) for arm, m in by_arm.items()}
        best = min(costs, key=lambda a: costs[a])
        out[regime] = {"costs": costs, "cheapest_arm": best,
                       "reading": REGIMES[regime]["reading"]}
    winners = {v["cheapest_arm"] for v in out.values()}
    out["_agreement"] = {
        "regimes": len(REGIMES),
        "distinct_winners": sorted(winners),
        "unanimous": len(winners) == 1,
        "interpretation": (
            "every declared cost regime prefers the same arm"
            if len(winners) == 1 else
            "the arms rank differently across cost regimes, so the choice is a "
            "SOC policy decision rather than an empirical one"),
    }
    return out
