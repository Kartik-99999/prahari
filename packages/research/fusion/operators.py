#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 5 — zero-parameter fusion operators.

Phase 4 found that PRAHARÍ's incumbent **anomaly-lift** was the weakest fusion
tested on every OT graph, and that replacing it — on the *unchanged* graph —
moved OT incident recall from 4/30 to 22/30. Phase 5 asks whether that is a
general PRAHARÍ weakness or an OT quirk.

NO PYTORCH. Every operator here is deterministic, zero-parameter, CPU-only and
explainable. Phase 4 already showed a zero-parameter statistic beating the GCN;
this phase tests whether the principle generalises.

THE FORMULA AUDIT (§P) — what actually differs between the operators:

  F0 anomaly_lift        percentile( PPR(a)_i / PR_uniform_i )
        denominator      uniform PageRank of the node  <-- the suspect
        self             implicit (teleport mass on i)
        degree           divides OUT structural centrality
        zero-neighbour   node is isolated: PPR ~ teleport, PR ~ teleport, ratio ~1
        range            ratio in (0, inf), then rank-calibrated
        failure mode     in a DENSE neighbourhood the uniform term grows with the
                         same edges that carry the anomaly heat, so the ratio
                         cancels the attack's own signal

  F1 neighbour_mean      percentile( mean_{j in N(i)} a_j )
        denominator      |N(i)|
        self             EXCLUDED
        zero-neighbour   falls back to a_i (documented, never 0 — scoring an
                         isolated node 0 would punish it for having no edges)

  F2 degree_norm_mass    percentile( a_i + sum_j w_ij a_j / sqrt(|N(i)|) )
        denominator      sqrt(degree)  <-- damps hubs without cancelling them
        self             INCLUDED additively
        this is Phase 4's winning operator, imported unchanged

  F3 neighbour_max       percentile( max_{j in N(i)} a_j )
  F4 neighbour_median    percentile( median_{j in N(i)} a_j )   robust to outliers
  F5 weighted variants   edge-weight blend (Phase 4) and symmetric degree
                         normalisation a_j / sqrt(d_i d_j)

Every operator returns a percentile-ranked score in [0,1], so it is directly
substitutable for `fused_score` and the downstream TAU keeps its meaning.
"""

from __future__ import annotations

import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
from scipy.stats import rankdata

_REPO_ROOT = Path(__file__).resolve().parents[3]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

# Phase 4 operators are IMPORTED, never re-implemented: §E forbids rewriting them
# to improve results, and a re-implementation would silently break the OT
# regression check.
from packages.research.graph.otfusion import (  # noqa: E402
    anomaly_lift as _p4_anomaly_lift,
)
from packages.research.graph.otfusion import (  # noqa: E402
    degree_normalised_mass as _p4_degree_norm,
)
from packages.research.graph.otfusion import (  # noqa: E402
    neighbour_mean as _p4_weighted_blend,
)

#: How an isolated node is scored. Declared, not silent.
ZERO_NEIGHBOUR_POLICY = "fallback_to_own_anomaly_score"


def pct(x: np.ndarray) -> np.ndarray:
    return rankdata(x, method="average") / len(x)


def adjacency(g, event_ids: list[str]) -> dict[int, list[tuple[int, float]]]:
    """Undirected neighbour lists. Self-loops are dropped: a self-loop would let
    a node's own score leak into its 'neighbourhood' and blur the very
    distinction F1/F3/F4 are built to test."""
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


def degrees(g, event_ids: list[str]) -> np.ndarray:
    nbr = adjacency(g, event_ids)
    return np.array([len(nbr.get(i, ())) for i in range(len(event_ids))], dtype=np.int64)


def _reduce(g, a: np.ndarray, ids: list[str], fn) -> np.ndarray:
    """Apply a pure neighbour reduction, with the declared zero-neighbour policy."""
    nbr = adjacency(g, ids)
    out = np.empty(len(ids), dtype=float)
    for i in range(len(ids)):
        nb = nbr.get(i)
        out[i] = a[i] if not nb else fn(np.array([a[j] for j, _ in nb]),
                                        np.array([w for _, w in nb]), a[i])
    return pct(out)


# --------------------------------------------------------------------------
# the operator set
# --------------------------------------------------------------------------
def F0_anomaly_lift(g, a: np.ndarray, ids: list[str]) -> np.ndarray:
    """The INCUMBENT. PRAHARÍ's personalized/uniform PageRank ratio, unchanged."""
    return _p4_anomaly_lift(g, a, ids)


def F1_neighbour_mean(g, a: np.ndarray, ids: list[str]) -> np.ndarray:
    """Unweighted mean of neighbour anomaly. Self EXCLUDED."""
    return _reduce(g, a, ids, lambda v, w, own: float(v.mean()))


def F2_degree_norm_mass(g, a: np.ndarray, ids: list[str]) -> np.ndarray:
    """Phase 4's winning operator, imported unchanged."""
    return _p4_degree_norm(g, a, ids)


def F3_neighbour_max(g, a: np.ndarray, ids: list[str]) -> np.ndarray:
    """Is the signal one highly suspicious neighbour?"""
    return _reduce(g, a, ids, lambda v, w, own: float(v.max()))


def F4_neighbour_median(g, a: np.ndarray, ids: list[str]) -> np.ndarray:
    """Robust aggregation — sensitivity to outlier neighbours."""
    return _reduce(g, a, ids, lambda v, w, own: float(np.median(v)))


def F5_weighted_blend(g, a: np.ndarray, ids: list[str]) -> np.ndarray:
    """Edge-weight weighted neighbour mean blended 50/50 with the node's own
    score. Phase 4's F1, imported unchanged."""
    return _p4_weighted_blend(g, a, ids, blend=0.5)


def F5b_symmetric_degree(g, a: np.ndarray, ids: list[str]) -> np.ndarray:
    """Symmetric degree normalisation: a_i + sum_j a_j / sqrt(d_i * d_j).

    Structure-only weighting (no labels, no tuning) — the classical GCN
    normalisation written as a closed-form statistic.
    """
    nbr = adjacency(g, ids)
    deg = np.array([max(1, len(nbr.get(i, ()))) for i in range(len(ids))], dtype=float)
    out = np.empty(len(ids), dtype=float)
    for i in range(len(ids)):
        nb = nbr.get(i)
        if not nb:
            out[i] = a[i]
            continue
        out[i] = a[i] + float(sum(a[j] / np.sqrt(deg[i] * deg[j]) for j, _ in nb))
    return pct(out)


def F_ueba_only(g, a: np.ndarray, ids: list[str]) -> np.ndarray:
    """No fusion at all — the floor every operator must clear."""
    return pct(a)


#: The Phase 5 operator matrix. All deterministic and zero-parameter.
OPERATORS = {
    "F0_anomaly_lift": F0_anomaly_lift,
    "F1_neighbour_mean": F1_neighbour_mean,
    "F2_degree_norm_mass": F2_degree_norm_mass,
    "F3_neighbour_max": F3_neighbour_max,
    "F4_neighbour_median": F4_neighbour_median,
    "F5_weighted_blend": F5_weighted_blend,
    "F5b_symmetric_degree": F5b_symmetric_degree,
    "F_ueba_only": F_ueba_only,
}

#: Operators eligible for SELECTION. F0 is the incumbent (always reported) and
#: F_ueba_only is the no-fusion floor; neither is a candidate replacement.
SELECTABLE = [k for k in OPERATORS if k not in ("F0_anomaly_lift", "F_ueba_only")]


def formula_audit() -> list[dict]:
    """Machine-readable version of the audit in this module's docstring."""
    return [
        {"operator": "F0_anomaly_lift",
         "formula": "PPR(a)_i / PR_uniform_i",
         "denominator": "uniform PageRank (structural centrality)",
         "self_contribution": "implicit via teleport",
         "degree_handling": "divides out centrality",
         "zero_neighbour": "ratio ~ 1 (isolated node)",
         "range": "(0, inf) then rank-calibrated",
         "suspected_failure": "the uniform term grows with the same edges that "
                              "carry anomaly heat, cancelling the signal in dense "
                              "neighbourhoods"},
        {"operator": "F1_neighbour_mean", "formula": "mean_j a_j",
         "denominator": "|N(i)|", "self_contribution": "excluded",
         "degree_handling": "averaged out", "zero_neighbour": ZERO_NEIGHBOUR_POLICY,
         "range": "[0,1] then rank-calibrated"},
        {"operator": "F2_degree_norm_mass",
         "formula": "a_i + sum_j w_ij a_j / sqrt(|N(i)|)",
         "denominator": "sqrt(degree)", "self_contribution": "additive",
         "degree_handling": "damped, not cancelled",
         "zero_neighbour": ZERO_NEIGHBOUR_POLICY, "range": "[0, inf) then ranked"},
        {"operator": "F3_neighbour_max", "formula": "max_j a_j",
         "denominator": "none", "self_contribution": "excluded",
         "degree_handling": "none", "zero_neighbour": ZERO_NEIGHBOUR_POLICY},
        {"operator": "F4_neighbour_median", "formula": "median_j a_j",
         "denominator": "none", "self_contribution": "excluded",
         "degree_handling": "none", "zero_neighbour": ZERO_NEIGHBOUR_POLICY},
        {"operator": "F5_weighted_blend",
         "formula": "0.5 a_i + 0.5 * sum_j w_ij a_j / sum_j w_ij",
         "denominator": "sum of edge weights", "self_contribution": "explicit 50%",
         "degree_handling": "weight-normalised", "zero_neighbour": ZERO_NEIGHBOUR_POLICY},
        {"operator": "F5b_symmetric_degree",
         "formula": "a_i + sum_j a_j / sqrt(d_i d_j)",
         "denominator": "sqrt(d_i d_j)", "self_contribution": "additive",
         "degree_handling": "symmetric normalisation",
         "zero_neighbour": ZERO_NEIGHBOUR_POLICY},
    ]


def score_distribution(a_fused: np.ndarray, y: np.ndarray, deg: np.ndarray) -> dict:
    """Descriptive score analysis (§Q). Labels used for ANALYSIS ONLY."""
    mal, ben = a_fused[y.astype(bool)], a_fused[~y.astype(bool)]
    order = np.argsort(-a_fused)
    k = max(1, int(0.01 * len(a_fused)))
    hi = deg > np.percentile(deg, 90) if len(deg) else np.zeros(len(a_fused), bool)
    lo = deg <= 1
    return {
        "malicious_mean": round(float(mal.mean()), 4) if mal.size else None,
        "benign_mean": round(float(ben.mean()), 4),
        "malicious_median": round(float(np.median(mal)), 4) if mal.size else None,
        "benign_p99": round(float(np.percentile(ben, 99)), 4),
        "separation": round(float(mal.mean() - ben.mean()), 4) if mal.size else None,
        "overlap_frac_mal_below_benign_p99": (
            round(float((mal < np.percentile(ben, 99)).mean()), 4) if mal.size else None),
        "top1pct_malicious_share": round(float(y[order[:k]].mean()), 4),
        "high_degree_mean_score": round(float(a_fused[hi].mean()), 4) if hi.any() else None,
        "low_degree_mean_score": round(float(a_fused[lo].mean()), 4) if lo.any() else None,
        "hub_amplification": (
            round(float(a_fused[hi].mean() - a_fused[~hi].mean()), 4) if hi.any() else None),
    }


def degree_buckets(deg: np.ndarray) -> dict[str, np.ndarray]:
    return {
        "d0": deg == 0,
        "d1": deg == 1,
        "d2_5": (deg >= 2) & (deg <= 5),
        "d6_20": (deg >= 6) & (deg <= 20),
        "d20plus": deg > 20,
    }
