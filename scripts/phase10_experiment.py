#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 10 — assembly-v2 operational validation.

  python scripts/phase10_experiment.py declare   # freeze proxies + cost regimes
  python scripts/phase10_experiment.py run       # TABLES 1-12, 15
  python scripts/phase10_experiment.py ablate    # TABLE 14 actor-semantics ablation
  python scripts/phase10_experiment.py order     # determinism / order invariance

Three arms consume an IDENTICAL selected event set, scores, timestamps and
entities. Only assembly semantics differ. The equality is asserted per run and a
violation aborts the experiment — assembly must not be able to change detection.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.datasets.fingerprint import sha256_json  # noqa: E402
from packages.evaluation.provenance import git_provenance, library_versions  # noqa: E402
from packages.research.assembly import invariants as INV  # noqa: E402
from packages.research.assembly.stage1 import edges as S1  # noqa: E402
from packages.research.assembly.v2_validation import cost as COST  # noqa: E402
from packages.research.assembly.v2_validation import metrics as M  # noqa: E402
from packages.research.multicampaign import compose as MC  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "p9", _REPO_ROOT / "scripts" / "phase9_experiment.py")
P9 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(P9)
P8 = P9.P8

OUT = _REPO_ROOT / "experiments" / "phase10"
RUNS = OUT / "runs"
SINGLE = ("s1", "s2", "ot")
MULTI = ("MC1_separated_same_generator", "MC2_overlapping_same_generator",
         "MC3_shared_host_not_user_overlapping",
         "MC4_shared_host_not_user_separated", "MC8_three_campaigns")
ALL = SINGLE + MULTI

#: A: current. B: C1 only. C: C1 + E-ACTOR-INFRA at OP1 and OP3.
ARMS = (("A_current", None, None, False),
        ("B_c1_only", None, INV.MAX_SPAN, False),
        ("C_assembly_v2", S1.ACTOR_INFRA, INV.MAX_SPAN, True))

UNAVAILABLE = {
    "MC5_SHARED_USER_NOT_HOST": (
        "No pair of available campaigns shares a user: attack identities are "
        "module constants. Unchanged from Phases 7-9."),
    "MC7_SHARED_NETWORK_INFRASTRUCTURE": (
        "s1 carries exactly one external IP and both s2 campaigns carry none, "
        "so no pair can share network infrastructure without rewriting event "
        "content. Unchanged from Phase 8."),
}


class DetectionChanged(RuntimeError):
    """Assembly altered something it must never touch."""


def fingerprint_inputs(ctx) -> dict:
    """The frozen inputs every arm must see identically (§C)."""
    df = ctx["df"]
    sel = sorted(ctx["selected"])
    return {
        "selected_event_ids": sha256_json(sel),
        "n_selected": len(sel),
        "scores": sha256_json(
            [[e, round(float(s), 12)] for e, s in
             sorted(zip(df["event_id"], df["anomaly_score"]))]),
        "timestamps": sha256_json(
            [[e, str(t)] for e, t in sorted(zip(df["event_id"], df["ts_dt"]))]),
        "entities": sha256_json(
            [[e, sorted(map(list, ctx["entities"][e]))] for e in sorted(ctx["entities"])]),
    }


def run_arms(ctx) -> dict:
    """Run all three arms, asserting input equality before and after each."""
    before = fingerprint_inputs(ctx)
    out = {}
    for label, rule, contract, op3 in ARMS:
        g, _recs, sup = P9.stage1(ctx, rule)
        res = P9.assemble(ctx, g, contract, op3)
        after = fingerprint_inputs(ctx)
        if after != before:
            raise DetectionChanged(
                f"{label} mutated a frozen input: "
                f"{[k for k in before if before[k] != after[k]]}")
        produced = {e for i in res.incidents for e in i["member_event_ids"]}
        if not produced <= ctx["selected"]:
            raise DetectionChanged(
                f"{label} emitted {len(produced - ctx['selected'])} events "
                "outside the selected set")
        out[label] = {"result": res, "n_stage1_edges":
                      g.subgraph(ctx["selected"]).number_of_edges(),
                      "n_suppressed_edges": len(sup)}
    return out, before


def cmd_declare(args) -> int:
    man = {
        "phase": 10,
        "declared_at_revision": git_provenance(_REPO_ROOT)["revision"],
        "question": ("Is the contamination reduction worth the increase in "
                     "incident count and analyst workload proxy?"),
        "arms": [{"name": a, "stage1_rule": r, "stage2_contract": c, "op3_guard": o}
                 for a, r, c, o in ARMS],
        "frozen": ["detector", "anomaly scores", "event selection", "TAU",
                   "PR_ALPHA", "graph inputs", "baseline_v1.yaml"],
        "workload_proxies": {
            "W1": "events in incidents / campaigns recovered",
            "W2": "incidents reviewed / campaigns recovered",
            "W3": "benign events in incidents / malicious events recovered",
            "W4": "contaminated events in campaign-bearing incidents / campaigns recovered",
            "W5": "largest incident size", "W6": "median incident size",
            "W7": "p95 incident size",
            "W8": "incidents containing zero malicious events"},
        "proxy_disclaimer": ("These are structural PROXIES. No analyst was timed "
                             "and no user study exists."),
        "dominance_axes": [list(a) for a in M.DOMINANCE_AXES],
        "cost_regimes": COST.REGIMES,
        "actor_states": {"KNOWN": "present and non-placeholder",
                         "MISSING": "absent / None / NaN",
                         "UNKNOWN": f"placeholder in {sorted(M.UNKNOWN_ACTOR_TOKENS)}",
                         "CONFLICTING": ">=2 distinct KNOWN actors in a component"},
        "actor_invariant": ("MISSING and UNKNOWN must NEVER satisfy 'distinct "
                            "actor'; suppression requires positive evidence of "
                            "two different KNOWN actors (fail-open)"),
        "measured_limitation": ("all eight scenarios contain ZERO missing or "
                                "unknown actors among selected events, so the "
                                "unknown-actor branch is exercised only by "
                                "synthetic fixtures"),
        "scenarios": list(ALL),
        "unavailable": UNAVAILABLE,
        "no_production_code_change": True,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    p = OUT / "phase10_selection_manifest.json"
    p.write_text(json.dumps(man, indent=2, default=str))
    print(f"\n  DECLARED before evaluation -> {p}")
    for a, r, c, o in ARMS:
        print(f"    {a:<16} stage1={r or 'current':<14} c1={c or 'none':<14} op3={o}")
    print(f"  workload proxies : W1..W8 (structural proxies, not measured time)")
    print(f"  cost regimes     : {list(COST.REGIMES)}")
    print(f"  dominance axes   : {[a for a, _ in M.DOMINANCE_AXES]}")
    for k in UNAVAILABLE:
        print(f"  {k}: UNAVAILABLE")
    print()
    return 0


def cmd_run(args) -> int:
    rows = []
    for name in ALL:
        ctx = P8.context(name)
        arms, fp = run_arms(ctx)
        mal, co = ctx["malicious"], ctx["campaign_of"]
        print(f"\n=== {name}  selected={fp['n_selected']} malicious={len(mal)} "
              f"campaigns={sorted(set(co.values()))}")
        print(f"    detection equality: selection={fp['selected_event_ids'][:12]} "
              f"scores={fp['scores'][:12]} ts={fp['timestamps'][:12]} "
              f"entities={fp['entities'][:12]}  (identical for all three arms)")
        print(f"    {'arm':<16}{'inc':>5}{'events':>8}{'mal':>5}{'contam ev':>10}"
              f"{'dirty inc':>10}{'pure inc':>9}{'med size':>10}{'max':>6}"
              f"{'W2':>7}{'W3':>7}{'W8':>5}")
        by_arm = {}
        for label, _r, _c, _o in ARMS:
            res = arms[label]["result"]
            m = M.arm_metrics(res.incidents, mal, co)
            by_arm[label] = m
            doc = {
                "identity": {"git_revision": git_provenance(_REPO_ROOT)["revision"],
                             "scenario": name, "arm": label,
                             "input_fingerprints": fp},
                "provenance": {"libraries": library_versions(),
                               "note": "detector/scores/selection frozen; "
                                       "services/graph unmodified"},
                "n_stage1_edges": arms[label]["n_stage1_edges"],
                "metrics": m.to_dict(),
                "campaign_metrics": MC.campaign_metrics(res.incidents, co),
                "coverage_frontier": M.coverage_frontier(res.incidents, mal, co),
                "stats": res.stats,
            }
            RUNS.mkdir(parents=True, exist_ok=True)
            (RUNS / f"{name}_{label}.json").write_text(
                json.dumps(doc, indent=2, default=str))
            rows.append(doc)
            print(f"    {label:<16}{m.n_incidents:>5}{m.n_events_in_incidents:>8}"
                  f"{m.n_malicious_recovered:>5}{m.contaminated_events:>10}"
                  f"{m.contaminated_incidents:>10}"
                  f"{m.purity['frac_eq_100']:>9.2f}{m.size['median']:>10.1f}"
                  f"{m.size['max']:>6}"
                  f"{m.workload['W2_incidents_per_campaign_recovered']:>7.2f}"
                  f"{m.workload['W3_benign_events_per_malicious_recovered']:>7.2f}"
                  f"{m.incidents_zero_malicious:>5}")

        # tradeoffs and dominance, both directions
        tr = {"C_vs_A": M.tradeoff(by_arm["A_current"], by_arm["C_assembly_v2"]),
              "C_vs_B": M.tradeoff(by_arm["B_c1_only"], by_arm["C_assembly_v2"]),
              "B_vs_A": M.tradeoff(by_arm["A_current"], by_arm["B_c1_only"])}
        dom = {}
        names = [a for a, _, _, _ in ARMS]
        for x in names:
            for y in names:
                if x != y:
                    dom[f"{x}>{y}"] = M.dominates(by_arm[x], by_arm[y])
        sens = COST.sensitivity(by_arm)
        (RUNS / f"{name}_analysis.json").write_text(json.dumps(
            {"tradeoff": tr, "dominance": dom, "cost_sensitivity": sens},
            indent=2, default=str))
        t = tr["C_vs_A"]
        print(f"    C vs A: {t['delta_incidents']:+d} incidents, "
              f"{t['delta_contaminated_events']:+d} contaminated events removed, "
              f"{t['contaminated_events_removed_per_added_incident']} removed per "
              f"added incident")
        print(f"    dominance: C>A={dom['C_assembly_v2>A_current']['dominates']}  "
              f"C>B={dom['C_assembly_v2>B_c1_only']['dominates']}  "
              f"B>A={dom['B_c1_only>A_current']['dominates']}")
        print(f"    cost winners: "
              f"{ {k: v['cheapest_arm'] for k, v in sens.items() if not k.startswith('_')} }"
              f"  unanimous={sens['_agreement']['unanimous']}")

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "arms.json").write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {OUT/'arms.json'}\n")
    return 0


def cmd_ablate(args) -> int:
    """TABLE 14 — actor-state semantics, on synthetic fixtures only (§O, §N)."""
    fan = {"SRV": {"alice", "bob"}, "WS": {"alice"}}
    cases = [
        ("host_only_same_actor", ("host", "SRV"), "alice", "alice"),
        ("host_only_distinct_known", ("host", "SRV"), "alice", "bob"),
        ("host_only_missing_actor", ("host", "SRV"), None, "bob"),
        ("host_only_unknown_token", ("host", "SRV"), "unknown", "bob"),
        ("host_only_empty_actor", ("host", "SRV"), "", "bob"),
        ("host_only_both_missing", ("host", "SRV"), None, None),
        ("single_actor_host_distinct", ("host", "WS"), "alice", "bob"),
    ]
    rows = []
    print(f"\n  {'case':<30}{'actor_a':<12}{'actor_b':<10}{'state_a':<10}"
          f"{'state_b':<10}{'suppressed':>12}")
    for label, ent, a, b in cases:
        reason = S1.suppressed_reason(frozenset({ent}), S1._actor(a), S1._actor(b),
                                      fan, S1.ACTOR_INFRA)
        rows.append({"case": label, "actor_a": a, "actor_b": b,
                     "state_a": M.actor_state(a), "state_b": M.actor_state(b),
                     "suppressed": bool(reason), "reason": reason})
        print(f"  {label:<30}{str(a):<12}{str(b):<10}{M.actor_state(a):<10}"
              f"{M.actor_state(b):<10}{str(bool(reason)):>12}")
    bad = [r for r in rows
           if r["suppressed"] and (r["state_a"] != M.KNOWN or r["state_b"] != M.KNOWN)]
    print(f"\n  fail-open invariant (MISSING/UNKNOWN never suppress): "
          f"{'HOLDS' if not bad else 'VIOLATED: ' + str(bad)}")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "actor_ablation.json").write_text(json.dumps(
        {"cases": rows, "fail_open_invariant_holds": not bad}, indent=2, default=str))
    print(f"  wrote {OUT/'actor_ablation.json'}\n")
    return 0


def cmd_order(args) -> int:
    rows = []
    for name in ALL:
        ctx = P8.context(name)
        print(f"\n=== {name}")
        for label, rule, contract, op3 in ARMS:
            sigs = set()
            for p in range(args.permutations):
                df = ctx["df"] if p == 0 else ctx["df"].sample(frac=1.0,
                                                               random_state=100 + p)
                cfg = P9.cfg_for(ctx, rule)
                g, _, _ = S1.build_explained_graph(df, ctx["entities"], cfg)
                res = P9.assemble(ctx, g, contract, op3)
                sigs.add(sha256_json(
                    [sorted(i["member_event_ids"]) for i in res.incidents]))
            ok = len(sigs) == 1
            rows.append({"scenario": name, "arm": label,
                         "permutations": args.permutations,
                         "distinct_signatures": len(sigs), "invariant": ok})
            print(f"    {label:<16}{args.permutations} perms -> {len(sigs)} "
                  f"signature(s) {'INVARIANT' if ok else 'ORDER-DEPENDENT'}")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "order_invariance.json").write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {OUT/'order_invariance.json'}\n")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="SENTINEL Phase 10.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for n, fn in (("declare", cmd_declare), ("run", cmd_run), ("ablate", cmd_ablate)):
        p = sub.add_parser(n)
        p.set_defaults(fn=fn)
    p = sub.add_parser("order")
    p.add_argument("--permutations", type=int, default=5)
    p.set_defaults(fn=cmd_order)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
