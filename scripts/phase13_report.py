#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 13 — TABLES 1-20. TIER 0 CONTROLLED throughout."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

OUT = _REPO_ROOT / "experiments" / "phase13"
ARMS = ("A_current", "B_c1", "C_c1_actor_infra")


def _load(n):
    p = OUT / n
    return json.loads(p.read_text()) if p.exists() else None


def rule(t):
    print(f"\n{t}\n{'=' * len(t)}")


def t1(d):
    rule("TABLE 1 — pre-registration integrity")
    p = d["preregistration"]
    print(f"  file          : {p['file']}")
    print(f"  locked sha256 : {p['locked_sha256']}")
    print(f"  verified      : {p['match']}")
    print(f"  claim level   : {d['claim_level']}")
    print(f"  {d['claim_level_note']}")


def t2(d):
    rule("TABLE 2 — scenario inventory")
    print(f"  {'scenario':<34}{'events':>7}{'camp':>6}{'corpus sha256':>18}  tests")
    for sid, r in d["scenarios"].items():
        fp = r["corpus_fingerprint"]
        print(f"  {sid:<34}{fp['n_events']:>7}"
              f"{r['spec']['expected_campaigns']:>6}"
              f"{fp['events_sha256'][:16]:>18}  {r['spec']['tests'][:36]}")


def t3():
    rule("TABLE 3 — arm definition (pre-registered; none added)")
    print(f"  {'arm':<20}{'OP1':<16}{'OP4 contract':<16}{'OP3 guard':<10}")
    print(f"  {'A_current':<20}{'current':<16}{'transitive':<16}{'no':<10}")
    print(f"  {'B_c1':<20}{'current':<16}{'C1_max_span':<16}{'no':<10}")
    print(f"  {'C_c1_actor_infra':<20}{'E-ACTOR-INFRA':<16}{'C1_max_span':<16}{'yes':<10}")


def t4(d, mut):
    rule("TABLE 4 — production-path isolation")
    ok = all(r["inputs_identical_across_arms"] for r in d["scenarios"].values())
    print(f"  inputs identical across all arms, all scenarios : {ok}")
    print(f"  assembly receives: event ids, timestamps, entities, actors")
    print(f"  assembly NEVER receives: campaign_id, incident_id, labels")
    if mut:
        poison = [m for m in mut["mutations"] if "campaign label" in m["mutation"]]
        if poison:
            print(f"  poisoned-label injection -> {poison[0]['verdict']}: "
                  f"{poison[0]['actual'][:60]}")


def t5678(d):
    for tbl, key, cols in (
        ("TABLE 5 — OP1 edge attribution", "structural",
         ("op1_edges", "op1_cross_campaign_edges", "op1_suppressed")),
        ("TABLE 6 — OP2 component integrity", "structural",
         ("op2_components", "op2_mixed_components", "op2_max_span_days")),
        ("TABLE 7 — OP3 edge attribution", "structural",
         ("op3_pairs", "op3_cross_campaign_pairs")),
        ("TABLE 8 — OP4 component integrity", "structural",
         ("op4_components", "op4_mixed_components", "op4_max_span_days")),
    ):
        rule(tbl)
        print(f"  {'scenario':<34}{'arm':<20}" + "".join(f"{c[:14]:>16}" for c in cols))
        for sid, r in d["scenarios"].items():
            for a in ARMS:
                v = r["arms"][a][key]
                print(f"  {sid[:33]:<34}{a:<20}" +
                      "".join(f"{v[c]:>16}" for c in cols))


def t9(d):
    rule("TABLE 9 — temporal violations")
    print(f"  {'scenario':<34}{'arm':<20}{'incidents':>10}{'violations':>12}"
          f"{'max viol d':>12}{'median d':>10}{'max d':>9}")
    for sid, r in d["scenarios"].items():
        for a in ARMS:
            t = r["arms"][a]["temporal"]
            print(f"  {sid[:33]:<34}{a:<20}{t['n_incidents']:>10}"
                  f"{t['max_span_violations']:>12}{t['max_violation_days']:>12.2f}"
                  f"{t['median_duration_days']:>10.2f}{t['max_duration_days']:>9.2f}")


def t101112(d):
    rule("TABLE 10 / 11 / 12 — campaign recall, fragmentation, merging")
    print(f"  {'scenario':<34}{'arm':<20}{'recall':>8}{'mean frag':>11}"
          f"{'pure':>6}{'mixed':>7}{'benign':>8}{'merge rate':>12}")
    for sid, r in d["scenarios"].items():
        for a in ARMS:
            c = r["arms"][a]["camp"]
            print(f"  {sid[:33]:<34}{a:<20}{c['campaign_recall']:>8.3f}"
                  f"{c['mean_fragmentation']:>11.2f}{c['pure_incidents']:>6}"
                  f"{c['mixed_incidents']:>7}{c['benign_incidents']:>8}"
                  f"{c['merging_rate']:>12.3f}")


def t13(d):
    rule("TABLE 13 — contamination")
    print(f"  {'scenario':<34}" + "".join(f"{a[:18]:>20}" for a in ARMS))
    for sid, r in d["scenarios"].items():
        print(f"  {sid[:33]:<34}" +
              "".join(f"{r['arms'][a]['camp']['cross_campaign_contamination']:>20}"
                      for a in ARMS))


def t1415(d):
    rule("TABLE 14 / 15 — purity and incident-size distribution")
    print(f"  {'scenario':<30}{'arm':<20}{'pur mean':>10}{'median':>8}{'=1.0':>7}"
          f"{'sz med':>8}{'sz max':>8}")
    for sid, r in d["scenarios"].items():
        for a in ARMS:
            p, s = r["arms"][a]["purity"], r["arms"][a]["size"]
            print(f"  {sid[:29]:<30}{a:<20}{p['mean']:>10.3f}{p['median']:>8.3f}"
                  f"{p['frac_eq_100']:>7.2f}{s['median']:>8.1f}{s['max']:>8}")


def t16(d):
    rule("TABLE 16 — coverage / workload frontier")
    print(f"  {'scenario':<28}{'arm':<20}{'target':>7}{'inc':>5}{'events':>8}"
          f"{'bad inc':>9}{'contam':>8}{'purity':>8}")
    for sid, r in list(d["scenarios"].items())[:8]:
        for a in ARMS:
            for t, v in r["arms"][a]["frontier"].items():
                if not v["reached"]:
                    continue
                print(f"  {sid[:27]:<28}{a:<20}{t:>7}{v['incidents_reviewed']:>5}"
                      f"{v['events_reviewed']:>8}{v['false_or_mixed_incidents']:>9}"
                      f"{v['contaminated_events']:>8}{v['purity']:>8.3f}")
    print("  (first 8 scenarios; full frontier in results.json)")


def t17(d):
    rule("TABLE 17 — Pareto status")
    from collections import Counter
    cnt = Counter()
    print(f"  {'scenario':<34}" + "".join(f"{a[:18]:>20}" for a in ARMS))
    for sid, r in d["scenarios"].items():
        print(f"  {sid[:33]:<34}" +
              "".join(f"{r['pareto'][a]['status']:>20}" for a in ARMS))
        for a in ARMS:
            cnt[(a, r["pareto"][a]["status"])] += 1
    print(f"\n  totals over {len(d['scenarios'])} scenarios:")
    for a in ARMS:
        dom = cnt[(a, "DOMINATED")]
        print(f"    {a:<20}DOMINATED in {dom:>2}  NON_DOMINATED in "
              f"{cnt[(a, 'NON_DOMINATED')]:>2}")


def t18(mut):
    rule("TABLE 18 — mutation testing")
    if not mut:
        print("  mutations.json missing")
        return
    print(f"  {'mutation':<44}{'verdict':>10}  observed")
    for m in mut["mutations"]:
        print(f"  {m['mutation'][:43]:<44}{m['verdict']:>10}  {m['actual'][:52]}")
    print(f"\n  mutations MISSED: {mut['missed']}")
    print("  CAUGHT = the guard fired.  CLEAN = correct behaviour verified.")


def t19(d):
    rule("TABLE 19 — hypothesis outcomes")
    for k, v in d["hypotheses"].items():
        print(f"\n  {k}: {v['outcome']}")
        print(f"     {v['statement']}")
        for kk, vv in v.items():
            if kk in ("statement", "outcome"):
                continue
            print(f"       {kk}: {vv}")


def t20(d):
    rule("TABLE 20 — claim matrix after Phase 13")
    print("  Every Phase 13 assembly result is TIER 0 CONTROLLED. No exception.")
    rows = [
        ("C1 reduces temporal violations", "SUPPORTED (TIER 0 CONTROLLED)"),
        ("C1 preserves campaign recall", "SUPPORTED (TIER 0 CONTROLLED)"),
        ("E-ACTOR-INFRA reduces contamination", "SUPPORTED (TIER 0 CONTROLLED)"),
        ("E-ACTOR-INFRA increases incident count", "OBSERVED (TIER 0 CONTROLLED)"),
        ("Detector generalization", "SUPPORTED (Phase 11, TIER 1)"),
        ("Calibration transfer", "REFUTED (Phase 11) — UNCHANGED"),
        ("C1 generalization", "UNVERIFIED — unchanged by TIER 0 evidence"),
        ("E-ACTOR-INFRA generalization", "UNVERIFIED — unchanged by TIER 0 evidence"),
        ("OT topology generalization", "UNVERIFIED"),
        ("Fusion / Temporal DL / GNN", "REFUTED"),
        ("Incident assembly generalization", "BLOCKED"),
        ("Baseline-v2", "NOT_JUSTIFIED"),
    ]
    for c, s in rows:
        print(f"  {c:<42}{s}")


def main() -> int:
    d, mut = _load("results.json"), _load("mutations.json")
    rev = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=_REPO_ROOT,
                         capture_output=True, text=True).stdout.strip()
    print("\nPRAHARÍ SENTINEL — PHASE 13 REPORT")
    print("pre-registered assembly falsification (TIER 0 CONTROLLED)")
    print(f"revision {rev}")
    if not d:
        print("\n  results.json missing — run `phase13_experiment.py run`")
        return 1
    t1(d); t2(d); t3(); t4(d, mut); t5678(d); t9(d); t101112(d)
    t13(d); t1415(d); t16(d); t17(d); t18(mut); t19(d); t20(d)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
