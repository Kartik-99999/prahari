#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 9 — stage-1 similarity integrity experiments.

  python scripts/phase9_experiment.py declare    # freeze the candidate rule FIRST
  python scripts/phase9_experiment.py taxonomy   # TABLE 1 edge taxonomy
  python scripts/phase9_experiment.py rootcause  # TABLES 2-6 attribution + cuts + hubs
  python scripts/phase9_experiment.py ablate     # TABLE 7 relation ablation + controls
  python scripts/phase9_experiment.py compare    # TABLES 8-11 A vs B vs C
  python scripts/phase9_experiment.py order      # TABLE 12 order invariance

C1 MAX_SPAN is FROZEN from Phase 8 throughout. Only stage-1 varies between arms
B and C, so any difference is attributable to stage-1 alone.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path

import networkx as nx

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.datasets.fingerprint import sha256_json  # noqa: E402
from packages.evaluation.provenance import git_provenance, library_versions  # noqa: E402
from packages.research.assembly import invariants as INV  # noqa: E402
from packages.research.assembly.pipelines import (  # noqa: E402
    fragmentation,
    incident_quality,
    select_events,
)
from packages.research.assembly.stage1 import attribution as ATTR  # noqa: E402
from packages.research.assembly.stage1 import edges as S1  # noqa: E402
from packages.research.graph import corrupt as C  # noqa: E402
from packages.research.multicampaign import compose as MC  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "p8", _REPO_ROOT / "scripts" / "phase8_experiment.py")
P8 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(P8)

OUT = _REPO_ROOT / "experiments" / "phase9"
RUNS = OUT / "runs"

#: The diagnostic set named by the Phase 9 brief (root-cause required by §E).
DIAGNOSTIC = ("MC2_overlapping_same_generator",
              "MC3_shared_host_not_user_overlapping")
#: Held out from candidate selection.
HELDOUT = ("s1", "s2", "ot", "MC1_separated_same_generator",
           "MC4_shared_host_not_user_separated", "MC8_three_campaigns")
ALL = ("s1", "s2", "ot") + DIAGNOSTIC + (
    "MC1_separated_same_generator", "MC4_shared_host_not_user_separated",
    "MC8_three_campaigns")

#: Declared in docs/research/PHASE9_PLAN.md before any held-out evaluation.
CANDIDATE_RULE = S1.ACTOR_INFRA

#: A: current stage-1 + current stage-2. B: current stage-1 + C1.
#: C: candidate stage-1 + C1. D: candidate at stage-1 AND OP3 + C1.
#:
#: Arm D was added AFTER arm C was measured, and is labelled as post-hoc
#: throughout. It exists because arm C separated MC3 in the SIMILARITY graph
#: and stage-2 immediately re-merged the campaigns on the same shared host:
#: OP3 matches on KEY_KINDS with no actor test at all, so the declared
#: argument has to be applied there too. It is the SAME rule at another
#: operation, not a new rule and not a tuned parameter.
ARMS = (("A_current", None, None, False),
        ("B_c1_only", None, INV.MAX_SPAN, False),
        ("C_candidate_c1", CANDIDATE_RULE, INV.MAX_SPAN, False),
        ("D_candidate_op3_c1", CANDIDATE_RULE, INV.MAX_SPAN, True))


def cfg_for(ctx, rule):
    """Stage-1 config mirroring production, with the ACTIVE kinds this scenario used."""
    from services.graph import fuse as F

    return S1.Stage1Config(
        window=F.WINDOW, decay_tau_hours=F.DECAY_TAU_HOURS,
        max_entity_events=F.MAX_ENTITY_EVENTS,
        kinds=F.active_graph_kinds(ctx["df"], ctx["entities"]),
        rule=rule)


def stage1(ctx, rule, *, kinds=None):
    cfg = cfg_for(ctx, rule)
    if kinds is not None:
        cfg.kinds = frozenset(kinds)
    return S1.build_explained_graph(ctx["df"], ctx["entities"], cfg)


def op3_guard_for(ctx):
    """The declared actor/infrastructure argument, applied at OP3."""
    user_of = dict(zip(ctx["df"]["event_id"], ctx["df"]["user"]))
    fan = S1.actor_fanout(ctx["entities"], user_of)

    def guard(a, b, shared):
        ok, _reason = S1.op3_merge_allowed(a.events, b.events, shared,
                                           user_of, fan)
        return ok
    return guard


def assemble(ctx, graph, contract, op3=False):
    inc = ctx["inc_mod"]
    return INV.assemble_safe(
        ctx["selected"], graph, ctx["entities"], ctx["ts"],
        key_kinds=inc.KEY_KINDS, window=inc.CAMPAIGN_WINDOW,
        contract=contract, min_events=inc.MIN_EVENTS,
        build_incident=P8.builder(ctx),
        op3_guard=(op3_guard_for(ctx) if op3 else None))


# --------------------------------------------------------------------------
def cmd_declare(args) -> int:
    """§Z — freeze the candidate BEFORE evaluating held-out scenarios."""
    man = {
        "phase": 9,
        "declared_at_revision": git_provenance(_REPO_ROOT)["revision"],
        "candidate_rule": CANDIDATE_RULE,
        "rule_statement": (
            "An edge is NOT created when (1) every shared entity is of kind "
            "host, (2) every such host is multi-actor (>=2 distinct users "
            "corpus-wide), and (3) the two events have different, known actors."),
        "rule_provenance": (
            "Symmetric completion of an argument the codebase already makes: "
            "GRAPH_KINDS excludes `user` because shared-actor edges drag a "
            "compromised account's unrelated benign activity into the incident. "
            "The same argument for a shared MULTI-USER SERVER is never made. "
            "Derived from code semantics and security semantics, NOT from test "
            "performance."),
        "rejected_before_trial": {
            "idf_discriminativeness_gate": (
                "REJECTED on measurement: host DB-EXAMS, which causes 100% of "
                "MC3 cross-campaign edges, has idf 2.753 — HIGHER than ordinary "
                "benign workstations WS01 (2.089) and WS04 (1.996). Any IDF "
                "threshold removing it would first remove far more legitimate "
                "connectivity.")},
        "parameters": "none — '>=2 distinct users' and 'different actor' are exact",
        "frozen_from_phase8": {"stage2_contract": INV.MAX_SPAN,
                               "note": "C1 held constant across arms B and C"},
        "diagnostic_set": list(DIAGNOSTIC),
        "heldout_set": list(HELDOUT),
        "arms": [{"name": a, "stage1_rule": r, "stage2_contract": c,
                  "op3_guard": o, "post_hoc": a.startswith("D_")}
                 for a, r, c, o in ARMS],
        "no_label_in_production_path": True,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    p = OUT / "phase9_selection_manifest.json"
    p.write_text(json.dumps(man, indent=2, default=str))
    print(f"\n  DECLARED before held-out evaluation -> {p}")
    print(f"  candidate rule : {CANDIDATE_RULE}")
    print(f"  parameters     : {man['parameters']}")
    print(f"  diagnostic set : {list(DIAGNOSTIC)}")
    print(f"  held-out set   : {list(HELDOUT)}")
    print(f"  rejected first : idf_discriminativeness_gate\n")
    return 0


def cmd_taxonomy(args) -> int:
    """TABLE 1 — stage-1 edge taxonomy, and equality with production."""
    from services.graph import fuse as F

    rows = {}
    print(f"\n  {'scenario':<38}{'edges':>8}{'user':>8}{'host':>8}{'extip':>7}"
          f"{'proc/file':>11}{'multi':>8}{'== prod?':>10}")
    for name in ALL:
        ctx = P8.context(name)
        g, recs, _ = stage1(ctx, None)
        gent = F.graph_entities(ctx["entities"], ctx["df"])
        idf = F.compute_idf(gent, len(ctx["df"]))
        prod = F.build_similarity_graph(ctx["df"], gent, idf)
        same = (set(map(frozenset, g.edges())) == set(map(frozenset, prod.edges())))
        t = S1.taxonomy_counts(recs)
        rows[name] = {"taxonomy": t, "n_edges": g.number_of_edges(),
                      "reproduces_production": same,
                      "active_kinds": sorted(cfg_for(ctx, None).kinds)}
        print(f"  {name:<38}{g.number_of_edges():>8}{t[S1.E_USER_ONLY]:>8}"
              f"{t[S1.E_HOST_ONLY]:>8}{t[S1.E_NETWORK_ONLY]:>7}"
              f"{t[S1.E_PROCESS_OR_FILE_ONLY]:>11}{t[S1.E_MULTI]:>8}"
              f"{str(same):>10}")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "taxonomy.json").write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {OUT/'taxonomy.json'}\n")
    return 0


def cmd_rootcause(args) -> int:
    """TABLES 2-6 — first cross-campaign edge, attribution, cuts, hubs."""
    out = {}
    for name in ALL:
        ctx = P8.context(name)
        camps = sorted(set(ctx["campaign_of"].values()))
        if len(camps) < 2:
            continue
        g, recs, _ = stage1(ctx, None)
        sub = g.subgraph(ctx["selected"])
        recs_sel = [r for r in recs
                    if r.event_a in ctx["selected"] and r.event_b in ctx["selected"]]

        summary = ATTR.campaign_edge_summary(sub, ctx["campaign_of"], recs_sel)
        first = ATTR.first_cross_campaign_edge(sub, ctx["campaign_of"], ctx["ts"],
                                               recs_sel)
        hubs = ATTR.hub_analysis(sub, ctx["campaign_of"], ctx["entities"], recs_sel)
        cuts = {}
        for i in range(len(camps)):
            for j in range(i + 1, len(camps)):
                c = ATTR.edge_cut(sub, ctx["campaign_of"], camps[i], camps[j])
                if c.get("cut_edges"):
                    c.update(ATTR.describe_cut(c["cut_edges"], recs_sel))
                cuts[f"{camps[i]}|{camps[j]}"] = c

        out[name] = {"summary": summary, "first_cross_campaign_edge": first,
                     "hubs": hubs, "edge_cuts": cuts}
        print(f"\n=== {name}")
        print(f"    edges={summary['n_edges']}  intra={summary['intra_campaign_edges']}"
              f"  CROSS={summary['cross_campaign_edges']}"
              f"  benign-touching={summary['edges_touching_benign']}")
        print(f"    cross categories: {summary['cross_campaign_categories']}")
        if first:
            print(f"    FIRST_CROSS_CAMPAIGN_EDGE  gap={first['timestamp_gap_hours']}h"
                  f"  shared={first['shared_kinds']} host={first['shared_host']}"
                  f"  user={first['shared_user']}")
            print(f"      category={first['category']}  legal={first['individually_legal']}")
        print(f"    hubs: max_deg={hubs['max_degree']} median={hubs['median_degree']}"
              f"  bridging_events={hubs['n_events_bridging_campaigns']}"
              f" (benign {hubs['n_benign_events_bridging_campaigns']})")
        print(f"    entities carrying cross edges: "
              f"{hubs['entities_carrying_cross_campaign_edges']}")
        for k, c in cuts.items():
            print(f"    cut {k}: {c.get('n_cut_edges')} edge(s) "
                  f"cats={c.get('categories')} dominant={c.get('dominant_entity')} "
                  f"({c.get('dominant_entity_share')})")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "rootcause.json").write_text(json.dumps(out, indent=2, default=str))
    print(f"\n  wrote {OUT/'rootcause.json'}\n")
    return 0


def cmd_ablate(args) -> int:
    """TABLE 7 — relation ablation, plus random / degree-preserving controls."""
    out = {}
    for name in ALL:
        ctx = P8.context(name)
        camps = sorted(set(ctx["campaign_of"].values()))
        base_kinds = sorted(cfg_for(ctx, None).kinds)
        g0, r0, _ = stage1(ctx, None)
        s0 = ATTR.campaign_edge_summary(g0.subgraph(ctx["selected"]),
                                        ctx["campaign_of"],
                                        [r for r in r0 if r.event_a in ctx["selected"]
                                         and r.event_b in ctx["selected"]])
        rows = {"baseline": s0, "active_kinds": base_kinds, "ablations": {},
                "controls": {}}
        print(f"\n=== {name}  kinds={base_kinds}  "
              f"edges={s0['n_edges']} intra={s0['intra_campaign_edges']} "
              f"cross={s0['cross_campaign_edges']}")
        print(f"    {'ablation':<22}{'edges':>8}{'intra kept':>12}{'cross kept':>12}"
              f"{'intra lost':>12}{'cross removed':>15}")
        for k in base_kinds:
            kinds = [x for x in base_kinds if x != k]
            g, r, _ = stage1(ctx, None, kinds=kinds)
            sub = g.subgraph(ctx["selected"])
            s = ATTR.campaign_edge_summary(
                sub, ctx["campaign_of"],
                [x for x in r if x.event_a in ctx["selected"]
                 and x.event_b in ctx["selected"]])
            rows["ablations"][f"drop_{k}"] = s
            print(f"    drop {k:<17}{s['n_edges']:>8}"
                  f"{s['intra_campaign_edges']:>12}{s['cross_campaign_edges']:>12}"
                  f"{s0['intra_campaign_edges'] - s['intra_campaign_edges']:>12}"
                  f"{s0['cross_campaign_edges'] - s['cross_campaign_edges']:>15}")
        # candidate rule as an "ablation" for comparability
        gc, rc, sup = stage1(ctx, CANDIDATE_RULE)
        subc = gc.subgraph(ctx["selected"])
        sc = ATTR.campaign_edge_summary(
            subc, ctx["campaign_of"],
            [x for x in rc if x.event_a in ctx["selected"]
             and x.event_b in ctx["selected"]])
        rows["candidate"] = sc
        rows["n_suppressed_edges"] = len(sup)
        print(f"    {'CANDIDATE ' + CANDIDATE_RULE:<22}{sc['n_edges']:>8}"
              f"{sc['intra_campaign_edges']:>12}{sc['cross_campaign_edges']:>12}"
              f"{s0['intra_campaign_edges'] - sc['intra_campaign_edges']:>12}"
              f"{s0['cross_campaign_edges'] - sc['cross_campaign_edges']:>15}")

        # §K topology controls on the SELECTED subgraph
        if len(camps) >= 2:
            for cname, fn in (("random", lambda gg: _rewire(gg, 42, False)),
                              ("degree_preserving", lambda gg: _rewire(gg, 42, True))):
                gg = fn(g0.subgraph(ctx["selected"]))
                s = ATTR.campaign_edge_summary(gg, ctx["campaign_of"], None)
                rows["controls"][cname] = s
                print(f"    control {cname:<14}{s['n_edges']:>8}"
                      f"{s['intra_campaign_edges']:>12}{s['cross_campaign_edges']:>12}")
        out[name] = rows
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "ablation.json").write_text(json.dumps(out, indent=2, default=str))
    print(f"\n  wrote {OUT/'ablation.json'}\n")
    return 0


def _rewire(graph: nx.Graph, seed: int, degree_preserving: bool) -> nx.Graph:
    """Random / degree-preserving control on an event graph (§K)."""
    import random

    rng = random.Random(seed)
    nodes = sorted(graph.nodes())
    m = graph.number_of_edges()
    if degree_preserving:
        g = nx.Graph()
        g.add_nodes_from(nodes)
        try:
            g.add_edges_from(graph.edges())
            nx.double_edge_swap(g, nswap=max(1, 5 * m), max_tries=100 * m, seed=seed)
        except (nx.NetworkXError, nx.NetworkXAlgorithmError):
            pass
        return g
    g = nx.Graph()
    g.add_nodes_from(nodes)
    while g.number_of_edges() < m:
        a, b = rng.sample(nodes, 2)
        g.add_edge(a, b)
    return g


def _record(ctx, name, label, r, stage1_rule, n_suppressed) -> dict:
    q = incident_quality(r.incidents, ctx["malicious"])
    doc = {
        "identity": {"git_revision": git_provenance(_REPO_ROOT)["revision"],
                     "scenario": name, "arm": label,
                     "stage1_rule": stage1_rule or "current",
                     "stage2_contract": r.contract,
                     "selection_sha256": sha256_json(sorted(ctx["selected"]))},
        "provenance": {"fingerprints": ctx["fingerprints"],
                       "libraries": library_versions(),
                       "note": "detector, scores, TAU, PR_ALPHA unchanged; "
                               "services/graph/{fuse,incidents}.py unmodified"},
        "stats": r.stats,
        "n_suppressed_stage1_edges": n_suppressed,
        "incident_quality": q.to_dict(),
        "fragmentation": fragmentation(r.incidents, ctx["malicious"]),
        "campaign_metrics": MC.campaign_metrics(r.incidents, ctx["campaign_of"]),
    }
    RUNS.mkdir(parents=True, exist_ok=True)
    (RUNS / f"{name}_{label}_{sha256_json(doc['identity'])[:12]}.json").write_text(
        json.dumps(doc, indent=2, default=str))
    return doc


def cmd_compare(args) -> int:
    """TABLES 8-11 — A (current) vs B (C1 only) vs C (candidate + C1)."""
    rows = []
    for name in ALL:
        ctx = P8.context(name)
        print(f"\n=== {name}  selected={len(ctx['selected'])} "
              f"malicious={len(ctx['malicious'])} "
              f"campaigns={sorted(set(ctx['campaign_of'].values()))}")
        print(f"    {'arm':<20}{'edges':>7}{'inc':>5}{'cov':>7}{'w.pur':>7}"
              f"{'mean pur':>10}{'maxspan':>9}{'viol':>6}{'merged':>8}{'sep':>6}"
              f"{'contam':>8}")
        for label, rule, contract, op3 in ARMS:
            g, recs, sup = stage1(ctx, rule)
            res = assemble(ctx, g, contract, op3)
            d = _record(ctx, name, label, res, rule, len(sup))
            d["identity"]["op3_guard"] = op3
            d["n_stage1_edges"] = g.subgraph(ctx["selected"]).number_of_edges()
            rows.append(d)
            q, cm, st = d["incident_quality"], d["campaign_metrics"], d["stats"]
            print(f"    {label:<20}{d['n_stage1_edges']:>7}{q['n_incidents']:>5}"
                  f"{q['coverage']:>7.3f}{q['purity_weighted']:>7.3f}"
                  f"{q['purity_mean']:>10.3f}{st['max_incident_span_days']:>9.2f}"
                  f"{st['incident_violations_max_span']:>6}"
                  f"{cm['merged_incidents']:>8}"
                  f"{cm['campaign_separation_rate']:>6.2f}"
                  f"{cm['contamination_benign_events']:>8}")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "compare.json").write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {OUT/'compare.json'}\n")
    return 0


def cmd_order(args) -> int:
    """TABLE 12 — input-order invariance for every arm."""
    import numpy as np

    rng = np.random.default_rng(42)
    rows = []
    for name in ALL:
        ctx = P8.context(name)
        print(f"\n=== {name}")
        for label, rule, contract, op3 in ARMS:
            sigs = set()
            for p in range(args.permutations):
                df = ctx["df"] if p == 0 else ctx["df"].sample(
                    frac=1.0, random_state=int(rng.integers(1 << 30)))
                cfg = cfg_for(ctx, rule)
                g, _, _ = S1.build_explained_graph(df, ctx["entities"], cfg)
                res = assemble(ctx, g, contract, op3)
                sigs.add(sha256_json(
                    [sorted(i["member_event_ids"]) for i in res.incidents]))
            ok = len(sigs) == 1
            rows.append({"scenario": name, "arm": label,
                         "permutations": args.permutations,
                         "distinct_signatures": len(sigs), "invariant": ok})
            print(f"    {label:<20}{args.permutations} perms -> {len(sigs)} "
                  f"signature(s) {'INVARIANT' if ok else 'ORDER-DEPENDENT'}")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "order_invariance.json").write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {OUT/'order_invariance.json'}\n")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="SENTINEL Phase 9.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for n, fn in (("declare", cmd_declare), ("taxonomy", cmd_taxonomy),
                  ("rootcause", cmd_rootcause), ("ablate", cmd_ablate),
                  ("compare", cmd_compare)):
        p = sub.add_parser(n)
        p.set_defaults(fn=fn)
    p = sub.add_parser("order")
    p.add_argument("--permutations", type=int, default=5)
    p.set_defaults(fn=cmd_order)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
