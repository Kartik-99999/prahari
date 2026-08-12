#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 8 — assembly integrity experiments.

  python scripts/phase8_experiment.py map        # audit every merge operation
  python scripts/phase8_experiment.py compose8   # build the 3-campaign stream
  python scripts/phase8_experiment.py compare    # current vs C1 vs C2 (TABLES 1,3-5,9,10)
  python scripts/phase8_experiment.py order      # input-order invariance (TABLE 8)

Only ASSEMBLY changes. The detector, event scores, TAU, PR_ALPHA, the similarity
graph and the incident scoring formula are the frozen production ones — the
incident builder is passed by reference into the research assembler rather than
reimplemented, so the arms cannot differ in scoring.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
from datetime import timedelta
from pathlib import Path

import numpy as np

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.datasets.fingerprint import sha256_json  # noqa: E402
from packages.evaluation.provenance import git_provenance, library_versions  # noqa: E402
from packages.research.assembly import invariants as INV  # noqa: E402
from packages.research.assembly.pipelines import (  # noqa: E402
    analyst_workload,
    fragmentation,
    incident_quality,
    select_events,
)
from packages.research.fusion import operators as OPS  # noqa: E402
from packages.research.multicampaign import compose as MC  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "p7", _REPO_ROOT / "scripts" / "phase7_experiment.py")
P7 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(P7)

OUT = _REPO_ROOT / "experiments" / "phase8"
RUNS = OUT / "runs"
DATA = Path(os.getenv("PRAHARI_DATA_ROOT", "/Users/kartikbhardwaj/prahari/data"))

#: PRAHARÍ's default production posture, established by Phases 5-7.
NO_FUSION = "F_ueba_only"

SINGLE = ("s1", "s2", "ot")
MULTI = ("MC1_separated_same_generator", "MC2_overlapping_same_generator",
         "MC3_shared_host_not_user_overlapping", "MC4_shared_host_not_user_separated",
         "MC8_three_campaigns")

#: Three campaigns in one network. Measured constructible: s1_a, s2_a and s2_b
#: have ZERO event-id collisions, and all three inhabit the scenario2 network.
#: Offsets are declared here and nowhere else.
MC8 = MC.CompositionSpec(
    composition_id="MC8_three_campaigns",
    description="Three campaigns: APT + two insiders, staggered 30 days apart",
    background_from="s2_a", expected_ground_truth_incidents=3,
    rationale="tests whether a chain of pairwise-legal merges collapses THREE "
              "campaigns rather than two; A and C are 60 days apart by "
              "construction, which no single pairwise merge may bridge",
    campaigns=[MC.CampaignSpec("s1_a", "s1", 42, "A", 0.0),
               MC.CampaignSpec("s2_a", "s2", 77, "B", 30.0),
               MC.CampaignSpec("s2_b", "s2", 4242, "C", 60.0)])

#: Required by the brief but NOT constructible. Reported, never fabricated.
UNAVAILABLE = {
    "MC5_SHARED_USER_NOT_HOST": (
        "No pair of available campaigns shares a user: attack identities are "
        "module constants (s1 uses admin.it/exam.clerk, both s2 runs use "
        "data.analyst). Already reported UNAVAILABLE in Phase 7; unchanged."),
    "MC7_SHARED_NETWORK_INFRASTRUCTURE": (
        "Two campaigns cannot share an external IP. Measured over malicious "
        "events: s1 has exactly one external address (203.0.113.66) and BOTH "
        "s2 campaigns have NONE — the insider scenario is purely internal. "
        "Constructing a shared-extip pair would require rewriting dst.ip on "
        "real events, which is forbidden. Not fabricated."),
}

#: The three arms. `None` = the current unbounded transitive closure.
ARMS = (("A_current", None),
        ("B1_max_span", INV.MAX_SPAN),
        ("B2_link_gap", INV.LINK_GAP))


def context(name: str) -> dict:
    """Frozen pipeline context for a single- or multi-campaign scenario."""
    if name in SINGLE:
        ctx = P7.P5.context(name, "frozen")
        ctx["campaign_of"] = {e: "A" for e in sorted(ctx["malicious"])}
    else:
        ctx = P7.mc_context(name)
    ctx["ts"] = dict(zip(ctx["df"]["event_id"], ctx["df"]["ts_dt"]))
    ctx["selected"] = set(select_events(
        ctx["event_ids"],
        OPS.F_ueba_only(ctx["graph"], ctx["anomaly"], ctx["event_ids"]),
        ctx["inc_mod"].TAU))
    return ctx


def builder(ctx):
    """The PRODUCTION incident builder, bound to this scenario's data.

    Passed into the research assembler so incident scoring is provably the same
    across arms — there is no second implementation to drift.
    """
    inc = ctx["inc_mod"]
    anomaly = dict(zip(ctx["df"]["event_id"], ctx["df"]["anomaly_score"]))

    def build(members: set[str]) -> dict:
        return inc._build_incident(members, ctx["df"], ctx["entities"],
                                   ctx["ts"], anomaly)
    return build


def run_arm(ctx, contract) -> INV.AssemblyResult:
    inc = ctx["inc_mod"]
    return INV.assemble_safe(
        ctx["selected"], ctx["nx"], ctx["entities"], ctx["ts"],
        key_kinds=inc.KEY_KINDS, window=inc.CAMPAIGN_WINDOW,
        contract=contract, min_events=inc.MIN_EVENTS,
        build_incident=builder(ctx))


# --------------------------------------------------------------------------
def cmd_map(args) -> int:
    """Audit every operation that can make two events one incident (TABLE 2)."""
    from services.graph import fuse as F

    rows = {}
    print(f"\n  OP1 pairwise similarity edge bound : {F.WINDOW}")
    print(f"  OP3 pairwise meta-merge bound      : 30 days (CAMPAIGN_WINDOW)")
    print(f"  OP2 / OP4 transitive closures      : UNBOUNDED (no temporal check)\n")
    print(f"  {'scenario':<38}{'sel':>6}{'st1':>5}{'inc':>5}"
          f"{'max st1 span':>14}{'max inc span':>14}{'max link gap':>14}{'viol':>6}")
    for name in SINGLE + MULTI:
        ctx = context(name)
        r = run_arm(ctx, None)
        s = r.stats
        rows[name] = s
        print(f"  {name:<38}{s['selected_events']:>6}{s['n_stage1_components']:>5}"
              f"{s['n_incidents']:>5}{s['max_stage1_span_days']:>14.2f}"
              f"{s['max_incident_span_days']:>14.2f}"
              f"{s['max_incident_link_gap_days']:>14.2f}"
              f"{s['incident_violations_max_span']:>6}")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "assembly_map.json").write_text(json.dumps(
        {"op_bounds": {"OP1_similarity_edge_hours": F.WINDOW.total_seconds() / 3600,
                       "OP3_meta_merge_days": 30,
                       "OP2_transitive": "UNBOUNDED",
                       "OP4_transitive": "UNBOUNDED"},
         "scenarios": rows}, indent=2, default=str))
    print(f"\n  wrote {OUT/'assembly_map.json'}\n")
    return 0


def _record(ctx, name, label, r, ref=None) -> dict:
    q = incident_quality(r.incidents, ctx["malicious"])
    doc = {
        "identity": {"git_revision": git_provenance(_REPO_ROOT)["revision"],
                     "scenario": name, "arm": label, "contract": r.contract,
                     "window_days": r.window.days,
                     "selection_sha256": sha256_json(sorted(ctx["selected"])),
                     "detector": NO_FUSION},
        "provenance": {"fingerprints": ctx["fingerprints"],
                       "libraries": library_versions(),
                       "assembly": "research candidate; production incidents.py "
                                   "unmodified; _build_incident by reference"},
        "stats": r.stats,
        "incident_quality": q.to_dict(),
        "fragmentation": fragmentation(r.incidents, ctx["malicious"]),
        "campaign_metrics": MC.campaign_metrics(r.incidents, ctx["campaign_of"]),
        "workload": analyst_workload(r.incidents, ctx["malicious"]),
        "incident_spans_days": sorted(
            round(c.span().total_seconds() / 86400.0, 3)
            for c in r.components if len(c.events) >= ctx["inc_mod"].MIN_EVENTS),
    }
    if ref is not None:
        doc["membership_delta_vs_current"] = INV.membership_delta(ref, r)
    RUNS.mkdir(parents=True, exist_ok=True)
    (RUNS / f"{name}_{label}_{sha256_json(doc['identity'])[:12]}.json").write_text(
        json.dumps(doc, indent=2, default=str))
    return doc


def cmd_compare(args) -> int:
    """Current vs invariant-safe assembly (TABLES 1, 3-5, 9, 10)."""
    rows = []
    for name in SINGLE + MULTI:
        ctx = context(name)
        print(f"\n=== {name}  selected={len(ctx['selected'])} "
              f"malicious={len(ctx['malicious'])} "
              f"campaigns={sorted(set(ctx['campaign_of'].values()))}")
        print(f"    {'arm':<14}{'inc':>5}{'cov':>7}{'purity':>8}{'maxspan':>9}"
              f"{'viol':>6}{'merged':>8}{'sep':>6}{'contam':>8}{'dropped':>9}")
        cur = None
        for label, contract in ARMS:
            r = run_arm(ctx, contract)
            if contract is None:
                cur = r
            INV.assert_same_selection(cur, r)
            d = _record(ctx, name, label, r, ref=cur)
            rows.append(d)
            q, cm, s = d["incident_quality"], d["campaign_metrics"], d["stats"]
            md = d.get("membership_delta_vs_current", {})
            print(f"    {label:<14}{q['n_incidents']:>5}{q['coverage']:>7.3f}"
                  f"{q['purity_top']:>8.3f}{s['max_incident_span_days']:>9.2f}"
                  f"{s['incident_violations_max_span']:>6}"
                  f"{cm['merged_incidents']:>8}"
                  f"{cm['campaign_separation_rate']:>6.2f}"
                  f"{cm['contamination_benign_events']:>8}"
                  f"{md.get('n_in_A_not_B', 0):>9}")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "compare.json").write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {OUT/'compare.json'}\n")
    return 0


def cmd_order(args) -> int:
    """TABLE 8 — input-order invariance over N permutations."""
    import networkx as nx

    rng = np.random.default_rng(42)
    rows = []
    for name in SINGLE + MULTI:
        ctx = context(name)
        print(f"\n=== {name}")
        for label, contract in ARMS:
            sigs = set()
            for p in range(args.permutations):
                ids = list(ctx["event_ids"])
                if p:
                    rng.shuffle(ids)
                # rebuild the graph with permuted node insertion order
                g = nx.Graph()
                g.add_nodes_from(ids)
                g.add_edges_from(ctx["nx"].edges(data=True))
                r = INV.assemble_safe(
                    ctx["selected"], g, ctx["entities"], ctx["ts"],
                    key_kinds=ctx["inc_mod"].KEY_KINDS,
                    window=ctx["inc_mod"].CAMPAIGN_WINDOW,
                    contract=contract, min_events=ctx["inc_mod"].MIN_EVENTS,
                    build_incident=builder(ctx))
                sigs.add(sha256_json(
                    [sorted(i["member_event_ids"]) for i in r.incidents]))
            ok = len(sigs) == 1
            rows.append({"scenario": name, "arm": label,
                         "permutations": args.permutations,
                         "distinct_signatures": len(sigs), "invariant": ok})
            print(f"    {label:<14}{args.permutations} permutations -> "
                  f"{len(sigs)} distinct signature(s) "
                  f"{'INVARIANT' if ok else 'ORDER-DEPENDENT'}")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "order_invariance.json").write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {OUT/'order_invariance.json'}\n")
    return 0



def cmd_compose8(args) -> int:
    """Build the three-campaign composition MC8 with the frozen generators."""
    srcs = {c.name: P7.SOURCES[c.name] for c in MC8.campaigns}
    srcs[MC8.background_from] = P7.SOURCES[MC8.background_from]
    res = MC.compose(MC8, srcs)
    d = DATA / f"mc_{MC8.composition_id}"
    paths = MC.write_composition(res, d)
    gt = res["ground_truth"]
    print(f"\n=== {MC8.composition_id}")
    print(f"    events={gt['total_events']} malicious={gt['malicious_count']} "
          f"campaigns={list(gt['campaigns'])}")
    for role, c in gt["campaigns"].items():
        print(f"      {role}: {c['name']} offset={c['offset_days']}d "
              f"events={c['malicious_events']}")

    import subprocess
    env = {**os.environ,
           "PRAHARI_SCENARIO_YAML": str(_REPO_ROOT / "packages/scenario/scenario2.yaml")}
    py = sys.executable
    subprocess.run([py, "-m", "services.ueba.features", "--events", str(paths["events"]),
                    "--out", str(d / "ueba_features.csv")],
                   cwd=_REPO_ROOT, env=env, check=True, capture_output=True)
    subprocess.run([py, "-m", "services.ueba.score", "--features",
                    str(d / "ueba_features.csv"), "--out", str(d / "ueba_scores.csv"),
                    "--no-write"],
                   cwd=_REPO_ROOT, env=env, check=True, capture_output=True)
    print(f"    scored -> {d}/ueba_scores.csv")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "mc8_composition.json").write_text(json.dumps(
        {"spec": MC8.to_dict(), "unavailable": UNAVAILABLE,
         "totals": {k: gt[k] for k in ("total_events", "malicious_count",
                                       "benign_count")}}, indent=2, default=str))
    for k in UNAVAILABLE:
        print(f"    {k}: UNAVAILABLE")
    print()
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="SENTINEL Phase 8.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("map")
    p.set_defaults(fn=cmd_map)
    p = sub.add_parser("compose8")
    p.set_defaults(fn=cmd_compose8)
    p = sub.add_parser("compare")
    p.set_defaults(fn=cmd_compare)
    p = sub.add_parser("order")
    p.add_argument("--permutations", type=int, default=5)
    p.set_defaults(fn=cmd_order)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
