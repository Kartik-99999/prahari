#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 8 — TABLES 1-10 from the persisted artifacts.

Reads only what the experiment runs wrote; computes no new science.

  python scripts/phase8_report.py
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

OUT = _REPO_ROOT / "experiments" / "phase8"
ARMS = ("A_current", "B1_max_span", "B2_link_gap")
SINGLE = ("s1", "s2", "ot")


def _load(name):
    p = OUT / name
    return json.loads(p.read_text()) if p.exists() else None


def rule(t):
    print(f"\n{t}\n{'=' * len(t)}")


def _by(cmp, scen, arm):
    for r in cmp:
        if r["identity"]["scenario"] == scen and r["identity"]["arm"] == arm:
            return r
    return None


def _scens(cmp):
    seen = []
    for r in cmp:
        s = r["identity"]["scenario"]
        if s not in seen:
            seen.append(s)
    return seen


def table1(cmp) -> None:
    rule("TABLE 1 — current vs invariant-safe assembly")
    print("  Identical event set in every row; only OP4 differs.")
    print(f"  {'scenario':<36}{'arm':<13}{'inc':>5}{'cov':>7}{'w.purity':>10}"
          f"{'mean pur':>10}{'max span':>10}{'violations':>12}")
    for s in _scens(cmp):
        for a in ARMS:
            r = _by(cmp, s, a)
            if not r:
                continue
            q, st = r["incident_quality"], r["stats"]
            print(f"  {s:<36}{a:<13}{q['n_incidents']:>5}{q['coverage']:>7.3f}"
                  f"{q['purity_weighted']:>10.3f}{q['purity_mean']:>10.3f}"
                  f"{st['max_incident_span_days']:>10.2f}"
                  f"{st['incident_violations_max_span']:>12}")


def table2(mp) -> None:
    rule("TABLE 2 — merge-operation audit and temporal bounds")
    b = mp["op_bounds"]
    print(f"  OP1 pairwise similarity edge : {b['OP1_similarity_edge_hours']:.0f} h  BOUNDED")
    print(f"  OP2 stage-1 components       : {b['OP2_transitive']}")
    print(f"  OP3 pairwise meta merge      : {b['OP3_meta_merge_days']} d  BOUNDED")
    print(f"  OP4 stage-2 components       : {b['OP4_transitive']}")
    print(f"\n  {'scenario':<36}{'st1 comps':>10}{'max st1 span':>14}"
          f"{'max inc span':>14}{'max link gap':>14}{'st1 viol':>10}")
    for s, v in mp["scenarios"].items():
        print(f"  {s:<36}{v['n_stage1_components']:>10}"
              f"{v['max_stage1_span_days']:>14.2f}{v['max_incident_span_days']:>14.2f}"
              f"{v['max_incident_link_gap_days']:>14.2f}"
              f"{v['stage1_violations_max_span']:>10}")


def table3(cmp) -> None:
    rule("TABLE 3 — multi-campaign merging")
    print(f"  {'scenario':<36}{'arm':<13}{'merged':>8}{'separation':>12}"
          f"{'cross pairs':>13}")
    for s in _scens(cmp):
        if s in SINGLE:
            continue
        for a in ARMS:
            r = _by(cmp, s, a)
            if not r:
                continue
            m = r["campaign_metrics"]
            print(f"  {s:<36}{a:<13}{m['merged_incidents']:>8}"
                  f"{m['campaign_separation_rate']:>12.3f}"
                  f"{str(m['cross_campaign_merge_pairs'] or '-'):>13}")


def table4(cmp) -> None:
    rule("TABLE 4 — fragmentation (one campaign split across incidents)")
    print(f"  {'scenario':<36}{'arm':<13}{'campaign':<10}{'recall':>8}{'fragments':>11}")
    for s in _scens(cmp):
        if s in SINGLE:
            continue
        for a in ARMS:
            r = _by(cmp, s, a)
            if not r:
                continue
            for c, v in r["campaign_metrics"]["per_campaign"].items():
                print(f"  {s:<36}{a:<13}{c:<10}{v['recall']:>8.3f}"
                      f"{v['fragmentation']:>11}")


def table5(cmp) -> None:
    rule("TABLE 5 — contamination and purity")
    print(f"  {'scenario':<36}{'arm':<13}{'contam':>8}{'contam rate':>13}"
          f"{'w.purity':>10}{'mean pur':>10}{'top pur':>9}")
    for s in _scens(cmp):
        for a in ARMS:
            r = _by(cmp, s, a)
            if not r:
                continue
            m, q = r["campaign_metrics"], r["incident_quality"]
            print(f"  {s:<36}{a:<13}{m['contamination_benign_events']:>8}"
                  f"{m['contamination_rate']:>13.4f}{q['purity_weighted']:>10.3f}"
                  f"{q['purity_mean']:>10.3f}{q['purity_top']:>9.3f}")


def table6(cmp) -> None:
    rule("TABLE 6 — bridge-event behaviour")
    print("  Measured as membership change vs the current assembler: an event that")
    print("  appears in an incident today and does not under the correction was")
    print("  acting as a link the contract refuses.")
    print(f"  {'scenario':<36}{'arm':<13}{'in A not B':>12}{'in B not A':>12}"
          f"{'identical':>11}")
    for s in _scens(cmp):
        for a in ARMS[1:]:
            r = _by(cmp, s, a)
            if not r or "membership_delta_vs_current" not in r:
                continue
            d = r["membership_delta_vs_current"]
            print(f"  {s:<36}{a:<13}{d['n_in_A_not_B']:>12}{d['n_in_B_not_A']:>12}"
                  f"{str(d['identical']):>11}")
    print("\n  The unit-level bridge battery lives in "
          "tests/test_phase8_assembly_integrity.py")


def table7(cmp) -> None:
    rule("TABLE 7 — transitive merge behaviour")
    print("  A violation means an incident exceeds CAMPAIGN_WINDOW although every")
    print("  pairwise merge that built it was legal.")
    print(f"  {'scenario':<36}{'arm':<13}{'max span':>10}{'viol max_span':>15}"
          f"{'viol link_gap':>15}")
    for s in _scens(cmp):
        for a in ARMS:
            r = _by(cmp, s, a)
            if not r:
                continue
            st = r["stats"]
            print(f"  {s:<36}{a:<13}{st['max_incident_span_days']:>10.2f}"
                  f"{st['incident_violations_max_span']:>15}"
                  f"{st['incident_violations_link_gap']:>15}")


def table8(order) -> None:
    rule("TABLE 8 — input-order invariance")
    print(f"  {'scenario':<36}{'arm':<13}{'permutations':>14}{'signatures':>12}"
          f"{'verdict':>12}")
    for r in order:
        print(f"  {r['scenario']:<36}{r['arm']:<13}{r['permutations']:>14}"
              f"{r['distinct_signatures']:>12}"
              f"{'INVARIANT' if r['invariant'] else 'ORDER-DEP':>12}")


def table9(cmp) -> None:
    rule("TABLE 9 — s1 / s2 / OT regression (historical event sets)")
    print("  The correction must not disturb single-campaign scenarios.")
    print(f"  {'scenario':<10}{'arm':<13}{'inc':>5}{'cov':>7}{'w.purity':>10}"
          f"{'max span':>10}{'contam':>8}{'identical to current?':>23}")
    for s in SINGLE:
        base = _by(cmp, s, "A_current")
        for a in ARMS:
            r = _by(cmp, s, a)
            if not r:
                continue
            q, st, m = r["incident_quality"], r["stats"], r["campaign_metrics"]
            same = "-" if a == "A_current" else str(
                r.get("membership_delta_vs_current", {}).get("identical")
                and q["n_incidents"] == base["incident_quality"]["n_incidents"]
                and st["max_incident_span_days"]
                == base["stats"]["max_incident_span_days"])
            print(f"  {s:<10}{a:<13}{q['n_incidents']:>5}{q['coverage']:>7.3f}"
                  f"{q['purity_weighted']:>10.3f}{st['max_incident_span_days']:>10.2f}"
                  f"{m['contamination_benign_events']:>8}{same:>23}")


def table10(cmp) -> None:
    rule("TABLE 10 — analyst workload")
    print(f"  {'scenario':<36}{'arm':<13}{'incidents':>11}{'events in':>11}"
          f"{'malicious':>11}{'benign':>8}{'events/inc':>12}")
    for s in _scens(cmp):
        for a in ARMS:
            r = _by(cmp, s, a)
            if not r:
                continue
            q = r["incident_quality"]
            n = max(1, q["n_incidents"])
            print(f"  {s:<36}{a:<13}{q['n_incidents']:>11}"
                  f"{q['events_in_incidents']:>11}{q['malicious_recovered']:>11}"
                  f"{q['benign_in_incidents']:>8}"
                  f"{q['events_in_incidents'] / n:>12.1f}")


def table11(mc8) -> None:
    rule("TABLE 11 — declared compositions and UNAVAILABLE results")
    if not mc8:
        print("  mc8_composition.json missing")
        return
    s = mc8["spec"]
    print(f"  {s['composition_id']}: {s['description']}")
    print(f"    rationale: {s['rationale']}")
    for c in s["campaigns"]:
        print(f"    {c['role']}: {c['name']} offset={c['offset_days']}d")
    print(f"    totals: {mc8['totals']}")
    print("\n  UNAVAILABLE (reported, never fabricated):")
    for k, v in mc8["unavailable"].items():
        print(f"    {k}")
        for i in range(0, len(v), 86):
            print(f"      {v[i:i + 86]}")


def main() -> int:
    cmp = _load("compare.json")
    mp = _load("assembly_map.json")
    order = _load("order_invariance.json")
    mc8 = _load("mc8_composition.json")

    rev = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=_REPO_ROOT,
                         capture_output=True, text=True).stdout.strip()
    print("\nPRAHARÍ SENTINEL — PHASE 8 REPORT")
    print("incident assembly integrity")
    print(f"revision {rev}  ·  contracts C1 MAX_SPAN / C2 LINK_GAP declared in "
          "docs/research/PHASE8_PLAN.md")

    if cmp:
        table1(cmp)
    if mp:
        table2(mp)
    if cmp:
        table3(cmp); table4(cmp); table5(cmp); table6(cmp); table7(cmp)
    if order:
        table8(order)
    if cmp:
        table9(cmp); table10(cmp)
    table11(mc8)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
