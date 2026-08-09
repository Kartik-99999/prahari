#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 6 — incident-assembly attribution.

Phase 5 established that NO fusion beats fusion at event-level detection on s1
and s2. The only remaining justification for fusion is that it "organises the
same evidence into better incidents". Phase 6 tests that claim.

THE STRUCTURAL FACT THAT SHAPES THIS PHASE
------------------------------------------
`services.graph.incidents.assemble` reads `fused_score` at exactly ONE place:

    high = set(df.loc[df["fused_score"] >= TAU, "event_id"])

Grouping (connected components), merging (shared key entity within the campaign
window) and incident scoring all use the GRAPH, the ENTITIES, the TIMESTAMPS and
`anomaly_score` — never the fused score. Therefore:

  * fusion's ONLY causal channel into the downstream is WHICH EVENTS PASS TAU;
  * given an identical event set, assembly is a pure function and every operator
    must produce byte-identical incidents (asserted in `assemble_from`);
  * because fused scores are percentile-ranked, `>= 0.90` always selects exactly
    the top 10% of events, so every pipeline operates at an IDENTICAL alert
    budget by construction.

The experiment therefore reduces to a clean question: at a fixed budget, does
fusion select a BETTER event set? Nothing here changes UEBA, TAU, PR_ALPHA, the
graph, the assembly implementation or the labels.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

_REPO_ROOT = Path(__file__).resolve().parents[3]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))


class EventSetViolation(AssertionError):
    """Raised when an assembly-only or ranking-only comparison changed the event set."""


# --------------------------------------------------------------------------
# event selection
# --------------------------------------------------------------------------
def select_events(event_ids: list[str], score: np.ndarray, tau: float) -> list[str]:
    """The events PRAHARÍ would hand to assembly. Deterministic, order-stable."""
    keep = np.asarray(score) >= tau
    return [e for e, k in zip(event_ids, keep) if k]


def assemble_from(ctx: dict, event_set: list[str], *, rank_score: np.ndarray | None = None):
    """Run the FROZEN assembly on an EXACT event set.

    A synthetic fused column is used purely to reproduce the given membership:
    1.0 inside the set, 0.0 outside. Because assembly only ever compares
    `fused_score` to TAU, this is an exact reproduction of "these events were
    selected", not an approximation — and it is what makes an assembly-only
    comparison possible at all.

    `rank_score` optionally RE-RANKS the resulting incidents (Pipeline C) by the
    mean score of their members. It cannot add or remove an event.
    """
    inc = ctx["inc_mod"]
    ids = ctx["event_ids"]
    want = set(event_set)
    df = ctx["df"].copy()
    df["fused_score"] = np.where(np.isin(ids, list(want)), 1.0, 0.0)

    incidents = inc.assemble(df, ctx["entities"], ctx["nx"])

    produced = {e for i in incidents for e in i["member_event_ids"]}
    if not produced <= want:
        raise EventSetViolation(
            f"assembly emitted {len(produced - want)} event(s) outside the frozen set"
        )

    if rank_score is not None:
        smap = dict(zip(ids, rank_score))
        for i in incidents:
            i["_rank_score"] = float(np.mean([smap[e] for e in i["member_event_ids"]]))
        incidents = sorted(incidents, key=lambda x: -x["_rank_score"])
        for r, i in enumerate(incidents, 1):
            i["id"] = f"INC-{r:03d}"
    return incidents


# --------------------------------------------------------------------------
# incident-quality metrics
# --------------------------------------------------------------------------
@dataclass
class AssemblyMetrics:
    n_incidents: int = 0
    coverage: float = 0.0
    malicious_recovered: int = 0
    n_malicious: int = 0
    events_in_incidents: int = 0
    benign_in_incidents: int = 0
    campaign_fragments: int = 0
    false_incidents: int = 0
    purity_mean: float = 0.0
    purity_median: float = 0.0
    purity_worst: float = 0.0
    purity_weighted: float = 0.0
    purity_top: float = 0.0
    largest_incident: int = 0
    median_incident: float = 0.0
    top_recall_n: int = 0
    incident_f1: float = 0.0
    per_incident: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = dict(self.__dict__)
        d["per_incident"] = self.per_incident[:20]
        return d


def incident_quality(incidents: list[dict], malicious: set[str]) -> AssemblyMetrics:
    """Purity, coverage and fragmentation over the assembled incidents.

    `purity` is malicious/total WITHIN an incident. Reported as an unweighted
    mean (every incident counts once, so a method cannot look good by emitting
    one enormous incident) AND size-weighted (which is what an analyst actually
    experiences).
    """
    n_mal = len(malicious)
    if not incidents:
        return AssemblyMetrics(n_malicious=n_mal)

    rows = []
    for i in incidents:
        members = set(i["member_event_ids"])
        m = len(members & malicious)
        rows.append({"id": i.get("id"), "size": len(members), "malicious": m,
                     "benign": len(members) - m,
                     "purity": m / max(1, len(members)),
                     "score": i.get("incident_score")})

    covered = {e for i in incidents for e in i["member_event_ids"]} & malicious
    pur = np.array([r["purity"] for r in rows])
    sizes = np.array([r["size"] for r in rows])
    top = max(rows, key=lambda r: r["malicious"])

    prec = top["purity"]
    rec = top["malicious"] / max(1, n_mal)
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0

    return AssemblyMetrics(
        n_incidents=len(incidents),
        coverage=round(len(covered) / max(1, n_mal), 5),
        malicious_recovered=len(covered),
        n_malicious=n_mal,
        events_in_incidents=int(sizes.sum()),
        benign_in_incidents=int(sizes.sum() - sum(r["malicious"] for r in rows)),
        campaign_fragments=sum(1 for r in rows if r["malicious"] > 0),
        false_incidents=sum(1 for r in rows if r["malicious"] == 0),
        purity_mean=round(float(pur.mean()), 5),
        purity_median=round(float(np.median(pur)), 5),
        purity_worst=round(float(pur.min()), 5),
        purity_weighted=round(float((pur * sizes).sum() / max(1, sizes.sum())), 5),
        purity_top=round(float(top["purity"]), 5),
        largest_incident=int(sizes.max()),
        median_incident=float(np.median(sizes)),
        top_recall_n=top["malicious"],
        incident_f1=round(f1, 5),
        per_incident=rows,
    )


def fragmentation(incidents: list[dict], malicious: set[str]) -> dict:
    """How the single ground-truth campaign maps onto predicted incidents.

    Every scenario here contains ONE campaign, so:
      over_fragmentation  = predicted incidents carrying part of the campaign
                            (ideal 1 — the campaign should be one incident)
      under_fragmentation = benign events swept into campaign-bearing incidents
                            (ideal 0 — the campaign should not absorb noise)
    Both are needed: optimising either alone is trivially gameable.
    """
    bearing = [i for i in incidents if set(i["member_event_ids"]) & malicious]
    swept = sum(len(set(i["member_event_ids"]) - malicious) for i in bearing)
    largest = max((len(set(i["member_event_ids"]) & malicious) for i in bearing),
                  default=0)
    return {
        "over_fragmentation": len(bearing),
        "under_fragmentation_benign_swept": swept,
        "campaign_in_largest_fragment": largest,
        "campaign_split_ratio": round(largest / max(1, len(malicious)), 5),
        "clean_incidents": sum(1 for i in incidents
                               if not (set(i["member_event_ids"]) & malicious)),
    }


def analyst_workload(incidents: list[dict], malicious: set[str],
                     targets: tuple[float, ...] = (0.5, 0.9, 1.0)) -> dict:
    """Events and incidents an analyst must review, in rank order, to reach a
    given malicious-event coverage. This is the operational currency: a method
    that doubles coverage while tripling the queue has not helped."""
    out = {}
    n_mal = max(1, len(malicious))
    for t in targets:
        seen_ev, seen_inc, found = 0, 0, set()
        reached = False
        for i in incidents:
            members = set(i["member_event_ids"])
            seen_inc += 1
            seen_ev += len(members)
            found |= members & malicious
            if len(found) / n_mal >= t - 1e-9:
                reached = True
                break
        out[f"{t:g}"] = {
            "target_coverage": t, "reached": reached,
            "events_reviewed": seen_ev if reached else None,
            "incidents_reviewed": seen_inc if reached else None,
            "coverage_achieved": round(len(found) / n_mal, 5),
        }
    return out


def assert_same_event_set(a: list[str], b: list[str], what: str) -> None:
    sa, sb = set(a), set(b)
    if sa != sb:
        raise EventSetViolation(
            f"{what}: event sets differ — {len(sa - sb)} only in A, "
            f"{len(sb - sa)} only in B (|A|={len(sa)}, |B|={len(sb)})"
        )
