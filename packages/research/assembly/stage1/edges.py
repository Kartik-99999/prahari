#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 9 — auditable stage-1 similarity.

RESEARCH ONLY. `services/graph/fuse.py` is not modified by this phase.

WHY THIS MODULE EXISTS
----------------------
Phase 8 established that MC2 and MC3 merge their campaigns during stage-1
similarity construction, before CAMPAIGN_WINDOW is ever consulted, so no
stage-2 correction can reach them. Answering "why did event A connect to event
B?" previously required reading `build_similarity_graph` and reasoning about an
inverted index. This module makes every edge carry its own explanation.

STAGE-1 SEMANTICS, AS IMPLEMENTED
---------------------------------
    edge(a,b) EXISTS  iff  a and b share >= 1 active-kind entity e
                      AND  |t_a - t_b| <= WINDOW (48h)
                      AND  df(e) <= MAX_ENTITY_EVENTS (1500)
                      AND  weight > 0
    weight = SUM_shared idf(e) * exp(-dt_hours / DECAY_TAU_HOURS)

It is OR-based (any single shared entity suffices) and effectively
UNTHRESHOLDED: idf(e) > 0 for every entity not present in literally every event,
so `weight > 0` rejects almost nothing. IDF is computed and then used only to
modulate edge WEIGHT — which only PageRank consumes — never edge EXISTENCE.

THE CANDIDATE RULE
------------------
`E-ACTOR-INFRA`, declared in docs/research/PHASE9_PLAN.md before any held-out
evaluation. An edge is suppressed when all of:

  1. every shared entity is a `host`;
  2. every such host is multi-actor (>= 2 distinct users corpus-wide);
  3. the two events have different, known actors.

This is the symmetric completion of an argument the codebase already makes:
`GRAPH_KINDS` excludes `user` because shared-actor edges "would drag a
compromised account's unrelated benign activity into the incident". The same
argument for a shared multi-user SERVER is never made — co-presence on a file
server is not evidence that two different people are running one campaign.

NO LABELS
---------
Nothing here reads a campaign id, ground truth, or any label. Every input is a
field stage-1 already extracts. Ground truth appears only in the analysis
helpers in `attribution.py`, which never feed the assembler.
"""

from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

import networkx as nx

#: Edge taxonomy. Categories are derived from the KINDS ACTUALLY SHARED, so no
#: semantics are invented — a category exists only if the implementation can
#: produce it.
E_USER_ONLY = "E1_user_only"
E_HOST_ONLY = "E2_host_only"
E_NETWORK_ONLY = "E3_extip_only"
E_PROCESS_OR_FILE_ONLY = "E4_process_or_file_only"
E_MULTI = "E5_multiple_kinds"
TAXONOMY = (E_USER_ONLY, E_HOST_ONLY, E_NETWORK_ONLY, E_PROCESS_OR_FILE_ONLY, E_MULTI)

UNAVAILABLE = "UNAVAILABLE"


def classify(shared: frozenset) -> str:
    """Deterministic edge category from the shared-entity kinds."""
    kinds = {k for k, _ in shared}
    if len(kinds) > 1:
        return E_MULTI
    if kinds == {"user"}:
        return E_USER_ONLY
    if kinds == {"host"}:
        return E_HOST_ONLY
    if kinds == {"extip"}:
        return E_NETWORK_ONLY
    if kinds and kinds <= {"process", "file"}:
        return E_PROCESS_OR_FILE_ONLY
    return E_MULTI


@dataclass(frozen=True)
class EdgeRecord:
    """The audit record for one stage-1 edge (§C).

    Fields that the scenario genuinely does not carry are reported as
    UNAVAILABLE rather than guessed.
    """

    event_a: str
    event_b: str
    timestamp_gap_hours: float
    shared_user: str | None
    shared_host: tuple[str, ...]
    shared_network: tuple[str, ...]
    shared_entity_count: int
    shared_kinds: tuple[str, ...]
    graph_relation: str
    similarity_score: float
    threshold: str
    category: str
    edge_reason: str
    actor_a: str
    actor_b: str
    suppressed_by: str | None = None

    def to_dict(self) -> dict:
        d = dict(self.__dict__)
        d["shared_host"] = list(self.shared_host)
        d["shared_network"] = list(self.shared_network)
        d["shared_kinds"] = list(self.shared_kinds)
        return d



#: Values that LOOK like an actor but carry no identity. A collector writing
#: "unknown" into actor.user must not be read as a real, distinct person.
UNKNOWN_ACTOR_TOKENS = frozenset({"", "-", "unknown", "n/a", "na", "null", "none"})


def _actor(value) -> str | None:
    """Normalise an actor to a KNOWN identity, or None.

    Two ways this silently goes wrong, both closed here:

      * pandas turns a missing `user` into NaN, which is TRUTHY, so two events
        with absent actors would read as two known, DIFFERENT actors;
      * a placeholder string such as "unknown" or "-" is truthy and non-empty,
        so it would read as a real actor distinct from every other actor.

    Either would let the rule suppress an edge on the strength of ABSENT
    evidence. Suppression must require positive evidence of two different known
    actors, so both collapse to None (fail-open).
    """
    if value is None:
        return None
    if isinstance(value, float) and value != value:      # NaN
        return None
    text = str(value).strip()
    if not text or text.lower() in UNKNOWN_ACTOR_TOKENS:
        return None
    return text


def actor_fanout(entities: dict, user_of: dict) -> dict[str, set]:
    """host -> distinct known actors observed on it, corpus-wide.

    This is what separates "shared infrastructure" from "personal endpoint"
    without consulting a label or a hand-maintained asset list.
    """
    fan: dict[str, set] = defaultdict(set)
    for eid, ents in entities.items():
        u = _actor(user_of.get(eid))
        if not u:
            continue
        for kind, val in ents:
            if kind == "host":
                fan[val].add(u)
    return fan


def document_frequency(entities: dict) -> dict[tuple, int]:
    df: dict[tuple, int] = defaultdict(int)
    for ents in entities.values():
        for e in ents:
            df[e] += 1
    return df


@dataclass
class Stage1Config:
    """All stage-1 knobs, mirrored from services.graph.fuse (not re-tuned)."""

    window: timedelta = timedelta(hours=48)
    decay_tau_hours: float = 24.0
    max_entity_events: int = 1500
    kinds: frozenset = frozenset({"host", "process", "file", "extip"})
    #: the declared Phase 9 candidate; None reproduces current behaviour
    rule: str | None = None
    extras: dict = field(default_factory=dict)


ACTOR_INFRA = "E-ACTOR-INFRA"
RULES = (ACTOR_INFRA,)


def suppressed_reason(shared: frozenset, actor_a, actor_b, fan: dict,
                      rule: str | None) -> str | None:
    """Does the declared rule suppress this edge? Returns the reason, or None.

    Kept separate from graph construction so the decision can be unit-tested
    and explained on its own.
    """
    if rule is None:
        return None
    if rule != ACTOR_INFRA:
        raise ValueError(f"unknown stage-1 rule {rule!r}")
    kinds = {k for k, _ in shared}
    if kinds != {"host"}:
        return None                      # some non-host evidence exists
    if not actor_a or not actor_b:
        return None                      # unknown actor: leave the edge alone
    if actor_a == actor_b:
        return None                      # same actor is real campaign evidence
    hosts = [v for k, v in shared if k == "host"]
    if not all(len(fan.get(h, ())) >= 2 for h in hosts):
        return None                      # a single-actor host is a real endpoint
    return (f"{ACTOR_INFRA}: only shared evidence is multi-actor host(s) "
            f"{sorted(hosts)} and actors differ ({actor_a} vs {actor_b})")


def build_explained_graph(df, entities: dict, cfg: Stage1Config,
                          *, selected: set[str] | None = None):
    """Rebuild stage-1 with a full audit record per edge.

    Reproduces `services.graph.fuse.build_similarity_graph` exactly when
    `cfg.rule is None`; a test asserts edge-for-edge equality.

    Returns (graph, records, suppressed_records).
    """
    ts = dict(zip(df["event_id"], df["ts_dt"]))
    user_of = dict(zip(df["event_id"], df["user"]))
    n = len(df)
    dfc = document_frequency(entities)
    idf = {e: math.log(n / c) for e, c in dfc.items()}
    fan = actor_fanout(entities, user_of)

    proj = {eid: {e for e in es if e[0] in cfg.kinds} for eid, es in entities.items()}

    index: dict[tuple, list] = defaultdict(list)
    for eid, ents in proj.items():
        for e in ents:
            index[e].append((ts[eid], eid))
    for lst in index.values():
        lst.sort(key=lambda x: x[0])

    pair_idf: dict[tuple, float] = defaultdict(float)
    pair_dt: dict[tuple, float] = {}
    pair_shared: dict[tuple, set] = defaultdict(set)
    for entity, lst in index.items():
        if len(lst) > cfg.max_entity_events:
            continue
        w = idf[entity]
        for j in range(len(lst)):
            tj, ej = lst[j]
            k = j - 1
            while k >= 0 and (tj - lst[k][0]) <= cfg.window:
                tk, ek = lst[k]
                key = (ej, ek) if ej < ek else (ek, ej)
                pair_idf[key] += w
                pair_shared[key].add(entity)
                if key not in pair_dt:
                    pair_dt[key] = abs((tj - tk).total_seconds()) / 3600.0
                k -= 1

    g = nx.Graph()
    g.add_nodes_from(df["event_id"].tolist())
    records, suppressed = [], []
    for (u, v), shared_idf in sorted(pair_idf.items()):
        if selected is not None and not (u in selected and v in selected):
            continue
        dt = pair_dt[(u, v)]
        weight = shared_idf * math.exp(-dt / cfg.decay_tau_hours)
        if weight <= 0:
            continue
        shared = frozenset(pair_shared[(u, v)])
        au, av = _actor(user_of.get(u)), _actor(user_of.get(v))
        reason = suppressed_reason(shared, au, av, fan, cfg.rule)
        hosts = tuple(sorted(x for k, x in shared if k == "host"))
        nets = tuple(sorted(x for k, x in shared if k == "extip"))
        users = sorted(x for k, x in shared if k == "user")
        rec = EdgeRecord(
            event_a=u, event_b=v,
            timestamp_gap_hours=round(dt, 4),
            shared_user=(users[0] if users else None),
            shared_host=hosts,
            shared_network=nets,
            shared_entity_count=len(shared),
            shared_kinds=tuple(sorted({k for k, _ in shared})),
            graph_relation="shared_entity_cooccurrence_within_window",
            similarity_score=round(weight, 6),
            threshold="weight > 0 (no similarity threshold is implemented)",
            category=classify(shared),
            edge_reason="shared " + ", ".join(
                f"{k}={x}" for k, x in sorted(shared)) + f" within {dt:.2f}h",
            actor_a=au or UNAVAILABLE,
            actor_b=av or UNAVAILABLE,
            suppressed_by=reason,
        )
        if reason:
            suppressed.append(rec)
            continue
        records.append(rec)
        g.add_edge(u, v, weight=weight)
    return g, records, suppressed


def taxonomy_counts(records) -> dict:
    out = {c: 0 for c in TAXONOMY}
    for r in records:
        out[r.category] += 1
    return out


# --------------------------------------------------------------------------
# OP3 — the same argument, at the stage-2 meta merge
# --------------------------------------------------------------------------
ACTOR_INFRA_OP3 = "E-ACTOR-INFRA-OP3"


def component_actors(events, user_of: dict) -> frozenset:
    """Known actors appearing in a component. Unknown actors are simply absent."""
    return frozenset(
        a for a in (_actor(user_of.get(e)) for e in events) if a)


def op3_merge_allowed(events_a, events_b, shared_key_entities, user_of: dict,
                      fan: dict) -> tuple[bool, str | None]:
    """Should two components be merged on shared KEY_KIND entities?

    Discovered AFTER the stage-1 result: suppressing every cross-campaign
    stage-1 edge separated MC3's campaigns in the similarity graph, and stage 2
    immediately re-merged them on the SAME shared host. `KEY_KINDS` is
    {host, extip} and OP3 applies no actor test whatsoever, so the
    shared-infrastructure defect recurs verbatim one operation later.

    This applies the declared E-ACTOR-INFRA argument at OP3: if the only thing
    two components share is multi-actor infrastructure, and their actor sets are
    DISJOINT, the shared server is not evidence that they are one campaign.
    """
    kinds = {k for k, _ in shared_key_entities}
    if kinds != {"host"}:
        return True, None
    aa = component_actors(events_a, user_of)
    ab = component_actors(events_b, user_of)
    if not aa or not ab:
        return True, None                    # unknown actors: leave it alone
    if aa & ab:
        return True, None                    # a shared actor is real evidence
    hosts = [v for k, v in shared_key_entities if k == "host"]
    if not all(len(fan.get(h, ())) >= 2 for h in hosts):
        return True, None                    # single-actor host is a real endpoint
    return False, (f"{ACTOR_INFRA_OP3}: only shared evidence is multi-actor "
                   f"host(s) {sorted(hosts)} and actor sets are disjoint "
                   f"({sorted(aa)} vs {sorted(ab)})")
