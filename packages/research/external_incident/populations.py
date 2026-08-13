#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 14 — parameterised TIER 0 risk populations.

TIER_0_CONTROLLED. NOT external validation, and never becomes it.

WHY THESE THREE FAMILIES
------------------------
Phase 13 found each of its two risks in exactly ONE scenario. One scenario is an
anecdote: it establishes that a thing CAN happen, not how often or under what
conditions. These families sweep a single declared parameter each so the risks
become rates.

  A  campaign duration      -> prices C1's frozen MAX_SPAN
  B  actor count            -> prices E-ACTOR-INFRA's actor ambiguity
  C  campaign count         -> measures what E-ACTOR-INFRA is FOR

Families B and C are deliberately adjacent. Both put several actors on one shared
host; they differ ONLY in whether those actors belong to one campaign or to
several. At the input the two look identical — same host, same actors, same
window — so if the rule cannot separate them, these sweeps show it as a pair of
curves rather than a story.

THE RULE IS NEVER SWEPT
-----------------------
Every family varies the CORPUS. MAX_SPAN, E-ACTOR-INFRA and the actor taxonomy
are frozen and hashed before any of this runs. The purpose is to price the frozen
rule, not to search for a better one.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from packages.research.corpus.synthetic import EventSpec, ScenarioSpec, render

#: Declared duration buckets (§J). Representative day-spans, one per bucket.
DURATION_BUCKETS = (
    ("lt_7d", 4), ("7_14d", 10), ("14_30d", 21),
    ("30_60d", 45), ("60_90d", 75), ("gt_90d", 120),
)
#: Actor counts swept in Family B.
ACTOR_COUNTS = (1, 2, 3, 4, 5, 6)
#: Campaign counts swept in Family C.
CAMPAIGN_COUNTS = (2, 3, 4, 5)

HOSTS = ("SRV-DB",)
ACTORS = ("alice", "bob", "carol", "dave", "erin", "frank")


@dataclass(frozen=True)
class Population:
    """A swept family member, with its declared parameter recorded."""

    population: str
    parameter: str
    value: int
    spec: ScenarioSpec
    expected_campaigns: int
    #: what the assembler SHOULD do, per the corpus design
    ideal_incidents: int

    def to_dict(self) -> dict:
        return {"population": self.population, "parameter": self.parameter,
                "value": self.value, "scenario_id": self.spec.scenario_id,
                "expected_campaigns": self.expected_campaigns,
                "ideal_incidents": self.ideal_incidents,
                "description": self.spec.description}


def _stage(actor, host, day, campaign, n=2):
    """One campaign stage: `n` linked events on one day."""
    base = day * 24.0
    return tuple(EventSpec(base + i, actor, (host,), campaign) for i in range(n))


# --------------------------------------------------------------------------
# Family A — campaign duration vs C1
# --------------------------------------------------------------------------
def family_a() -> list[Population]:
    """ONE campaign, ONE actor, stages spread over a declared duration.

    Every stage shares the actor and the host, so nothing but DURATION can drive
    a split. Any recall loss is attributable to MAX_SPAN alone.
    """
    out = []
    for bucket, days in DURATION_BUCKETS:
        n_stages = 4
        step = days / (n_stages - 1)
        events = ()
        for k in range(n_stages):
            events += _stage("alice", "WS-A", step * k, "A")
        spec = ScenarioSpec(
            scenario_id=f"P14A_duration_{bucket}",
            description=f"one campaign spanning {days} days over {n_stages} stages",
            tests="C1 MAX_SPAN cost as a function of campaign duration",
            events=events, expected_campaigns=1,
            notes=f"bucket={bucket}; MAX_SPAN=30d is frozen and not swept")
        out.append(Population("A_duration", "campaign_days", days, spec, 1, 1))
    return out


# --------------------------------------------------------------------------
# Family B — actor count within ONE campaign
# --------------------------------------------------------------------------
def family_b() -> list[Population]:
    """ONE campaign, ONE shared host, N distinct compromised actors.

    This is the R2 risk parameterised. The ideal assembler emits ONE incident for
    every N: the campaign is a single intrusion that moved between accounts.
    """
    out = []
    for n in ACTOR_COUNTS:
        events = ()
        for k in range(n):
            events += _stage(ACTORS[k], HOSTS[0], k * 0.5, "A")
        spec = ScenarioSpec(
            scenario_id=f"P14B_actors_{n}",
            description=f"one campaign, one shared host, {n} compromised actor(s)",
            tests="E-ACTOR-INFRA false-separation rate vs compromised-account count",
            events=events, expected_campaigns=1,
            notes="lateral movement across accounts; ideal output is ONE incident")
        out.append(Population("B_multi_actor", "n_actors", n, spec, 1, 1))
    return out


# --------------------------------------------------------------------------
# Family C — separate campaigns sharing infrastructure
# --------------------------------------------------------------------------
def family_c() -> list[Population]:
    """M genuinely separate campaigns, disjoint actors, ONE shared host.

    The population E-ACTOR-INFRA exists to fix. Ideal output is M incidents.
    Structurally near-identical to Family B at the same actor count — the ONLY
    difference is the ground truth, which the assembler never sees.
    """
    out = []
    for m in CAMPAIGN_COUNTS:
        events = ()
        for k in range(m):
            events += _stage(ACTORS[k], HOSTS[0], k * 0.5, chr(ord("A") + k))
        spec = ScenarioSpec(
            scenario_id=f"P14C_campaigns_{m}",
            description=f"{m} separate campaigns, disjoint actors, one shared host",
            tests="E-ACTOR-INFRA contamination reduction vs campaign count",
            events=events, expected_campaigns=m,
            notes="ideal output is M separate incidents")
        out.append(Population("C_shared_infra", "n_campaigns", m, spec, m, m))
    return out


def all_populations() -> list[Population]:
    return family_a() + family_b() + family_c()


def build(pop: Population):
    """Render one population member into (corpus, ground truth)."""
    return render(pop.spec)


def adjacency_check() -> dict:
    """Prove Families B and C are structurally comparable at equal actor count.

    If the assembler could tell them apart from the INPUT alone, the ambiguity
    would not be real. This records how similar their inputs actually are.
    """
    out = {}
    for n in (2, 3, 4, 5):
        b = next(p for p in family_b() if p.value == n)
        c = next(p for p in family_c() if p.value == n)
        bc, _ = build(b)
        cc, _ = build(c)

        def sig(corpus):
            return sorted(
                (e.actor_value, tuple(sorted(x.entity_id for x in e.entities
                                             if x.entity_type.value == "HOST")))
                for e in corpus.events)
        out[str(n)] = {
            "n": n,
            "same_actor_host_structure": sig(bc) == sig(cc),
            "b_events": len(bc.events), "c_events": len(cc.events),
            "note": ("identical actor/host structure; the ONLY difference is "
                     "ground-truth campaign membership, which assembly never sees"),
        }
    return out
