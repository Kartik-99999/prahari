#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 13 — run the frozen assembler over the Phase 12 corpus.

WHAT THIS BRIDGES
-----------------
Phase 12 produced `IREvent` objects with typed entities and an actor status.
Phases 8-9 produced the assembler, which consumes a similarity graph, an
entities map and a timestamp map. This module builds those inputs from the
corpus using the FROZEN stage-1 rule — it does not reimplement the rule.

WHY EVERY EVENT IS "SELECTED"
-----------------------------
The corpus carries no anomaly scores, and inventing them would introduce a
detector into an assembly experiment. Instead the ENTIRE corpus is the selected
event set for every arm. That is the strongest possible form of H5's condition:
detector output is not merely identical across arms, it is constant, so any
difference observed is attributable to assembly alone.

LABEL ISOLATION
---------------
`build_inputs` takes a Corpus and returns assembly inputs. It never sees a
GroundTruth. The evaluation functions take ground truth, and they run AFTER
assembly has produced its answer. There is no path from a label to a merge
decision, and `poisoned_corpus` exists to prove the guard would catch one.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

import networkx as nx

from packages.research.assembly import invariants as INV
from packages.research.assembly.stage1 import edges as S1
from packages.research.corpus.schema import EntityType

#: Frozen from production. Phase 13 changes none of them.
WINDOW = timedelta(hours=48)
CAMPAIGN_WINDOW = timedelta(days=30)
KEY_KINDS = {"host", "extip"}
MIN_EVENTS = 2

#: Corpus entity types -> the kind strings the frozen assembler expects.
KIND_OF = {
    EntityType.HOST: "host", EntityType.IP: "extip", EntityType.NETWORK: "extip",
    EntityType.USER: "user", EntityType.PROCESS: "process",
    EntityType.FILE: "file", EntityType.PLC: "host", EntityType.DEVICE: "host",
    EntityType.SERVICE: "host", EntityType.OTHER: "other",
}


@dataclass
class AssemblyInputs:
    """Exactly what the assembler receives. Contains NO labels."""

    event_ids: tuple[str, ...]
    ts: dict
    entities: dict
    user_of: dict
    selected: set

    def fingerprint(self) -> dict:
        from packages.datasets.fingerprint import sha256_json

        return {
            "event_ids": sha256_json(sorted(self.event_ids)),
            "timestamps": sha256_json(
                [[e, str(self.ts[e])] for e in sorted(self.ts)]),
            "entities": sha256_json(
                [[e, sorted(map(list, self.entities[e]))]
                 for e in sorted(self.entities)]),
            "actors": sha256_json(
                [[e, self.user_of.get(e)] for e in sorted(self.user_of)]),
            "n_selected": len(self.selected),
        }


def build_inputs(corpus) -> AssemblyInputs:
    """Corpus -> assembly inputs. Takes no ground truth and cannot leak one."""
    ts, entities, user_of = {}, {}, {}
    for e in corpus.events:
        ts[e.event_id] = e.timestamp
        ents = set()
        for ent in e.entities:
            kind = KIND_OF[ent.entity_type]
            if kind != "other":
                ents.add((kind, ent.entity_id))
        entities[e.event_id] = ents
        # actor_value is non-null ONLY when the corpus says KNOWN
        user_of[e.event_id] = e.actor_value
    ids = tuple(e.event_id for e in corpus.events)
    return AssemblyInputs(ids, ts, entities, user_of, set(ids))


def stage1_graph(inp: AssemblyInputs, rule: str | None) -> tuple:
    """OP1 — the frozen similarity rule, with optional E-ACTOR-INFRA.

    Reimplements nothing: the suppression decision comes from
    `S1.suppressed_reason`, the same function Phase 9 froze.
    """
    import math
    from collections import defaultdict

    fan = S1.actor_fanout(inp.entities, inp.user_of)
    n = max(1, len(inp.event_ids))
    dfc = defaultdict(int)
    for ents in inp.entities.values():
        for x in ents:
            dfc[x] += 1
    idf = {x: math.log(n / c) for x, c in dfc.items()}

    index = defaultdict(list)
    for eid, ents in inp.entities.items():
        for x in ents:
            index[x].append((inp.ts[eid], eid))
    for lst in index.values():
        lst.sort(key=lambda t: (t[0], t[1]))

    pair_shared, pair_dt = defaultdict(set), {}
    for entity, lst in index.items():
        for j in range(len(lst)):
            tj, ej = lst[j]
            k = j - 1
            while k >= 0 and (tj - lst[k][0]) <= WINDOW:
                tk, ek = lst[k]
                key = (ej, ek) if ej < ek else (ek, ej)
                pair_shared[key].add(entity)
                pair_dt.setdefault(key, abs((tj - tk).total_seconds()) / 3600.0)
                k -= 1

    g = nx.Graph()
    g.add_nodes_from(sorted(inp.event_ids))
    kept, suppressed = [], []
    for (u, v), shared in sorted(pair_shared.items()):
        w = sum(idf[x] for x in shared) * math.exp(-pair_dt[(u, v)] / 24.0)
        if w <= 0:
            continue
        reason = S1.suppressed_reason(frozenset(shared), inp.user_of.get(u),
                                      inp.user_of.get(v), fan, rule)
        rec = {"a": u, "b": v, "shared": sorted(shared),
               "kinds": sorted({k for k, _ in shared}),
               "gap_hours": round(pair_dt[(u, v)], 4), "weight": round(w, 6),
               "suppressed_by": reason}
        if reason:
            suppressed.append(rec)
            continue
        kept.append(rec)
        g.add_edge(u, v, weight=w)
    return g, kept, suppressed


def op3_guard_for(inp: AssemblyInputs):
    """E-ACTOR-INFRA at the stage-2 meta merge, as frozen in Phase 9."""
    fan = S1.actor_fanout(inp.entities, inp.user_of)

    def guard(a, b, shared):
        return S1.op3_merge_allowed(a.events, b.events, shared,
                                    inp.user_of, fan)[0]
    return guard


@dataclass
class Arm:
    name: str
    stage1_rule: str | None
    contract: str | None
    op3: bool


#: The pre-registered arms. No candidate may be added to the primary comparison.
ARMS = (
    Arm("A_current", None, None, False),
    Arm("B_c1", None, INV.MAX_SPAN, False),
    Arm("C_c1_actor_infra", S1.ACTOR_INFRA, INV.MAX_SPAN, True),
)


def run_arm(corpus, arm: Arm) -> dict:
    """Assemble one arm. Returns incidents plus full structural detail."""
    inp = build_inputs(corpus)
    g, kept, suppressed = stage1_graph(inp, arm.stage1_rule)

    def build_incident(members):
        t = [inp.ts[m] for m in members]
        return {"incident_score": float(len(members)),
                "n_events": len(members),
                "first_seen": min(t).isoformat(), "last_seen": max(t).isoformat(),
                "member_event_ids": sorted(members)}

    res = INV.assemble_safe(
        inp.selected, g, inp.entities, inp.ts,
        key_kinds=KEY_KINDS, window=CAMPAIGN_WINDOW,
        contract=arm.contract, min_events=MIN_EVENTS,
        build_incident=build_incident,
        op3_guard=(op3_guard_for(inp) if arm.op3 else None))

    comps = INV.build_components(inp.selected, g, inp.entities, inp.ts, KEY_KINDS)
    op3_pairs = INV.candidate_pairs(
        comps, CAMPAIGN_WINDOW, op3_guard_for(inp) if arm.op3 else None)
    return {
        "arm": arm.name, "inputs": inp, "graph": g,
        "op1_edges": kept, "op1_suppressed": suppressed,
        "op2_components": comps, "op3_pairs": op3_pairs,
        "op4_components": res.components, "incidents": res.incidents,
        "stats": res.stats, "fingerprint": inp.fingerprint(),
    }


def poisoned_corpus(corpus, ground_truth):
    """Attach campaign labels to event objects to prove the guard catches it.

    Used ONLY by the mutation harness. If `build_inputs` ever grew a path to a
    label, this would silently start working — which is why the mutation test
    asserts it does NOT.
    """
    class _Poisoned:
        def __init__(self, ev, cid):
            self._ev = ev
            self.campaign_id = cid          # the forbidden field

        def __getattr__(self, item):
            return getattr(self._ev, item)

    events = tuple(_Poisoned(e, ground_truth.campaign_of.get(e.event_id))
                   for e in corpus.events)

    class _C:
        pass
    c = _C()
    c.events = events
    c.corpus_id = corpus.corpus_id
    c.provenance = corpus.provenance
    return c
