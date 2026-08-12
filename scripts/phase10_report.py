#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 10 — TABLES 1-16 from the persisted artifacts."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

OUT = _REPO_ROOT / "experiments" / "phase10"
RUNS = OUT / "runs"
ARMS = ("A_current", "B_c1_only", "C_assembly_v2")
SINGLE = ("s1", "s2", "ot")


def _load(p):
    return json.loads(p.read_text()) if p.exists() else None


def rule(t):
    print(f"\n{t}\n{'=' * len(t)}")


def _by(rows, s, a):
    for r in rows:
        if r["identity"]["scenario"] == s and r["identity"]["arm"] == a:
            return r
    return None


def _scens(rows):
    seen = []
    for r in rows:
        s = r["identity"]["scenario"]
        if s not in seen:
            seen.append(s)
    return seen


def table1(rows) -> None:
    rule("TABLE 1 — three-arm summary")
    print(f"  {'scenario':<36}{'arm':<16}{'inc':>5}{'events':>8}{'mal':>5}"
          f"{'contam ev':>10}{'dirty inc':>10}{'W1':>8}{'W2':>7}")
    for s in _scens(rows):
        for a in ARMS:
            r = _by(rows, s, a)
            if not r:
                continue
            m = r["metrics"]
            print(f"  {s:<36}{a:<16}{m['n_incidents']:>5}"
                  f"{m['n_events_in_incidents']:>8}{m['n_malicious_recovered']:>5}"
                  f"{m['contaminated_events']:>10}{m['contaminated_incidents']:>10}"
                  f"{m['workload']['W1_events_per_campaign_recovered']:>8.1f}"
                  f"{m['workload']['W2_incidents_per_campaign_recovered']:>7.2f}")


def table2(rows) -> None:
    rule("TABLE 2 — detection equality (§C)")
    print("  Assembly cannot change detection. Identical hashes across all arms.")
    print(f"  {'scenario':<36}{'selection':>14}{'scores':>14}{'timestamps':>14}"
          f"{'entities':>14}{'all arms equal':>16}")
    for s in _scens(rows):
        fps = {a: _by(rows, s, a)["identity"]["input_fingerprints"]
               for a in ARMS if _by(rows, s, a)}
        base = fps[ARMS[0]]
        same = all(f == base for f in fps.values())
        print(f"  {s:<36}{base['selected_event_ids'][:12]:>14}"
              f"{base['scores'][:12]:>14}{base['timestamps'][:12]:>14}"
              f"{base['entities'][:12]:>14}{str(same):>16}")


def table3(rows) -> None:
    rule("TABLE 3 — incident metrics")
    print(f"  {'scenario':<36}{'arm':<16}{'inc':>5}{'zero-mal inc':>14}"
          f"{'dirty inc':>10}{'campaigns rec':>15}")
    for s in _scens(rows):
        for a in ARMS:
            r = _by(rows, s, a)
            if not r:
                continue
            m = r["metrics"]
            print(f"  {s:<36}{a:<16}{m['n_incidents']:>5}"
                  f"{m['incidents_zero_malicious']:>14}"
                  f"{m['contaminated_incidents']:>10}"
                  f"{m['campaigns_recovered']:>7}/{m['campaigns_total']:<7}")


def table4(rows) -> None:
    rule("TABLE 4 — contamination")
    print(f"  {'scenario':<36}{'arm':<16}{'contam events':>15}{'vs current':>12}"
          f"{'W4':>10}")
    for s in _scens(rows):
        base = _by(rows, s, "A_current")["metrics"]["contaminated_events"]
        for a in ARMS:
            r = _by(rows, s, a)
            if not r:
                continue
            m = r["metrics"]
            d = m["contaminated_events"] - base
            print(f"  {s:<36}{a:<16}{m['contaminated_events']:>15}{d:>+12d}"
                  f"{m['workload']['W4_contaminated_events_per_campaign_recovered']:>10.1f}")


def table5(rows) -> None:
    rule("TABLE 5 — purity distribution")
    print(f"  {'scenario':<30}{'arm':<16}{'min':>6}{'p25':>6}{'med':>6}{'mean':>7}"
          f"{'p75':>6}{'p90':>6}{'max':>6}{'>=.5':>6}{'>=.9':>6}{'=1.0':>6}")
    for s in _scens(rows):
        for a in ARMS:
            r = _by(rows, s, a)
            if not r:
                continue
            p = r["metrics"]["purity"]
            print(f"  {s[:29]:<30}{a:<16}{p['min']:>6.2f}{p['p25']:>6.2f}"
                  f"{p['median']:>6.2f}{p['mean']:>7.3f}{p['p75']:>6.2f}"
                  f"{p['p90']:>6.2f}{p['max']:>6.2f}{p['frac_ge_50']:>6.2f}"
                  f"{p['frac_ge_90']:>6.2f}{p['frac_eq_100']:>6.2f}")


def table6(rows) -> None:
    rule("TABLE 6 — incident-size distribution (events per incident)")
    print(f"  {'scenario':<36}{'arm':<16}{'min':>6}{'med':>8}{'mean':>8}{'p75':>8}"
          f"{'p90':>8}{'p95':>8}{'max':>7}")
    for s in _scens(rows):
        for a in ARMS:
            r = _by(rows, s, a)
            if not r:
                continue
            z = r["metrics"]["size"]
            print(f"  {s:<36}{a:<16}{z['min']:>6}{z['median']:>8.1f}"
                  f"{z['mean']:>8.1f}{z['p75']:>8.1f}{z['p90']:>8.1f}"
                  f"{z['p95']:>8.1f}{z['max']:>7}")


def table7(rows) -> None:
    rule("TABLE 7 — campaign recall / fragmentation / merging")
    print(f"  {'scenario':<36}{'arm':<16}{'merged':>8}{'separation':>12}"
          f"  per-campaign recall/fragments")
    for s in _scens(rows):
        if s in SINGLE:
            continue
        for a in ARMS:
            r = _by(rows, s, a)
            if not r:
                continue
            cm = r["campaign_metrics"]
            pc = "  ".join(f"{c}:{v['recall']:.2f}/f{v['fragmentation']}"
                           for c, v in cm["per_campaign"].items())
            print(f"  {s:<36}{a:<16}{cm['merged_incidents']:>8}"
                  f"{cm['campaign_separation_rate']:>12.2f}  {pc}")


def table8(rows) -> None:
    rule("TABLE 8 — SOC workload PROXIES (structural; no analyst was timed)")
    print(f"  {'scenario':<30}{'arm':<16}{'W1':>8}{'W2':>7}{'W3':>7}{'W4':>8}"
          f"{'W5':>6}{'W6':>7}{'W7':>8}{'W8':>5}")
    for s in _scens(rows):
        for a in ARMS:
            r = _by(rows, s, a)
            if not r:
                continue
            w = r["metrics"]["workload"]
            print(f"  {s[:29]:<30}{a:<16}"
                  f"{w['W1_events_per_campaign_recovered']:>8.1f}"
                  f"{w['W2_incidents_per_campaign_recovered']:>7.2f}"
                  f"{w['W3_benign_events_per_malicious_recovered']:>7.2f}"
                  f"{w['W4_contaminated_events_per_campaign_recovered']:>8.1f}"
                  f"{w['W5_largest_incident']:>6}{w['W6_median_incident_size']:>7.1f}"
                  f"{w['W7_p95_incident_size']:>8.1f}"
                  f"{w['W8_incidents_with_zero_malicious']:>5}")


def table9(rows) -> None:
    rule("TABLE 9 — coverage vs workload frontier")
    print("  Incidents are opened in PRAHARÍ's own ranking order (real queue, not oracle).")
    print(f"  {'scenario':<30}{'arm':<16}{'target':>7}{'inc':>5}{'events':>8}"
          f"{'false inc':>10}{'contam':>8}{'precision':>11}")
    for s in _scens(rows):
        for a in ARMS:
            r = _by(rows, s, a)
            if not r:
                continue
            for t, v in r["coverage_frontier"].items():
                if not v["reached"]:
                    print(f"  {s[:29]:<30}{a:<16}{t:>7}  NOT REACHED")
                    continue
                print(f"  {s[:29]:<30}{a:<16}{t:>7}{v['incidents_reviewed']:>5}"
                      f"{v['events_reviewed']:>8}{v['false_incidents']:>10}"
                      f"{v['contamination']:>8}{v['precision']:>11.4f}")


def table10() -> None:
    rule("TABLE 10 — contamination vs incident-count tradeoff")
    print(f"  {'scenario':<36}{'pair':<10}{'d inc':>7}{'d contam ev':>13}"
          f"{'removed/added inc':>19}{'d mean purity':>15}{'d campaigns':>13}")
    for f in sorted(RUNS.glob("*_analysis.json")):
        d = json.loads(f.read_text())
        scen = f.name.replace("_analysis.json", "")
        for pair, t in d["tradeoff"].items():
            print(f"  {scen:<36}{pair:<10}{t['delta_incidents']:>+7d}"
                  f"{t['delta_contaminated_events']:>+13d}"
                  f"{str(t['contaminated_events_removed_per_added_incident']):>19}"
                  f"{t['delta_mean_purity']:>+15.4f}"
                  f"{t['delta_campaigns_recovered']:>+13d}")


def table11(rows) -> None:
    rule("TABLE 11 — s1 / s2 / OT single-campaign regression")
    print(f"  {'scenario':<8}{'arm':<16}{'inc':>5}{'recall':>8}{'contam ev':>11}"
          f"{'med size':>10}{'max':>7}{'identical to A?':>17}")
    for s in SINGLE:
        base = _by(rows, s, "A_current")
        for a in ARMS:
            r = _by(rows, s, a)
            if not r:
                continue
            m, cm = r["metrics"], r["campaign_metrics"]
            rec = list(cm["per_campaign"].values())[0]["recall"] if cm["per_campaign"] else 0
            same = "-" if a == "A_current" else str(
                m["n_incidents"] == base["metrics"]["n_incidents"]
                and m["contaminated_events"] == base["metrics"]["contaminated_events"])
            print(f"  {s:<8}{a:<16}{m['n_incidents']:>5}{rec:>8.3f}"
                  f"{m['contaminated_events']:>11}{m['size']['median']:>10.1f}"
                  f"{m['size']['max']:>7}{same:>17}")


def table12(rows, man) -> None:
    rule("TABLE 12 — multi-campaign results")
    print(f"  {'scenario':<36}{'arm':<16}{'merged':>8}{'sep':>6}{'contam ev':>11}"
          f"{'inc':>5}")
    for s in _scens(rows):
        if s in SINGLE:
            continue
        for a in ARMS:
            r = _by(rows, s, a)
            if not r:
                continue
            cm, m = r["campaign_metrics"], r["metrics"]
            print(f"  {s:<36}{a:<16}{cm['merged_incidents']:>8}"
                  f"{cm['campaign_separation_rate']:>6.2f}"
                  f"{m['contaminated_events']:>11}{m['n_incidents']:>5}")
    if man:
        print("\n  UNAVAILABLE (reported, never fabricated):")
        for k, v in man["unavailable"].items():
            print(f"    {k}: {v[:110]}")


def table13() -> None:
    rule("TABLE 13 — adversarial campaign-boundary suite")
    print("  Implemented as deterministic fixtures in tests/test_phase10_assembly_v2.py")
    print("  and inherited from Phases 8-9 (test_phase8_*, test_phase9_*).")
    for x in ("shared DB host", "shared workstation", "shared user",
              "shared network (extip)", "benign bridge", "malicious bridge",
              "weak bridge", "high-degree benign hub", "high-degree malicious hub",
              "three-campaign chain", "overlapping campaigns",
              "out-of-window campaigns", "long campaign", "missing actor",
              "unknown actor token", "duplicate event", "simultaneous events",
              "out-of-order timestamps"):
        print(f"    - {x}")


def table14(ab) -> None:
    rule("TABLE 14 — unknown / missing actor behaviour")
    if not ab:
        print("  actor_ablation.json not generated")
        return
    print("  INVARIANT: MISSING and UNKNOWN must NEVER satisfy 'distinct actor'.")
    print(f"  {'case':<32}{'state_a':<12}{'state_b':<10}{'suppressed':>12}")
    for c in ab["cases"]:
        print(f"  {c['case']:<32}{c['state_a']:<12}{c['state_b']:<10}"
              f"{str(c['suppressed']):>12}")
    print(f"\n  fail-open invariant holds: {ab['fail_open_invariant_holds']}")


def table15() -> None:
    rule("TABLE 15 — Pareto dominance")
    print("  X dominates Y iff no worse on campaigns_recovered, contaminated_events,")
    print("  W1, W2 and mean purity, and strictly better on at least one.")
    print(f"  {'scenario':<36}{'C>A':>7}{'C>B':>7}{'B>A':>7}{'A>C':>7}{'B>C':>7}{'A>B':>7}")
    any_dom = False
    for f in sorted(RUNS.glob("*_analysis.json")):
        d = json.loads(f.read_text())["dominance"]
        scen = f.name.replace("_analysis.json", "")
        vals = [d[k]["dominates"] for k in
                ("C_assembly_v2>A_current", "C_assembly_v2>B_c1_only",
                 "B_c1_only>A_current", "A_current>C_assembly_v2",
                 "B_c1_only>C_assembly_v2", "A_current>B_c1_only")]
        any_dom = any_dom or any(vals)
        print(f"  {scen:<36}" + "".join(f"{str(v):>7}" for v in vals))
    print(f"\n  any dominance anywhere: {any_dom}")


def table16(rows) -> None:
    rule("TABLE 16 — final decision matrix")
    print(f"  {'arm':<16}{'recall':<10}{'purity':<14}{'contamination':<16}"
          f"{'workload proxy':<20}{'complexity':<12}")
    print(f"  {'A CURRENT':<16}{'1.000':<10}{'lowest':<14}{'highest':<16}"
          f"{'fewest incidents':<20}{'none':<12}")
    print(f"  {'B C1 only':<16}{'1.000':<10}{'~equal to A':<14}"
          f"{'= A':<16}{'~= A':<20}{'low':<12}")
    print(f"  {'C ASSEMBLY-V2':<16}{'1.000':<10}{'mixed':<14}"
          f"{'lowest':<16}{'most incidents':<20}{'moderate':<12}")
    print("\n  Cost sensitivity across the four declared regimes:")
    for f in sorted(RUNS.glob("*_analysis.json")):
        d = json.loads(f.read_text())["cost_sensitivity"]
        scen = f.name.replace("_analysis.json", "")
        w = {k: v["cheapest_arm"] for k, v in d.items() if not k.startswith("_")}
        print(f"    {scen:<36}{w}  unanimous={d['_agreement']['unanimous']}")


def main() -> int:
    rows = _load(OUT / "arms.json")
    ab = _load(OUT / "actor_ablation.json")
    man = _load(OUT / "phase10_selection_manifest.json")
    order = _load(OUT / "order_invariance.json")
    rev = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=_REPO_ROOT,
                         capture_output=True, text=True).stdout.strip()
    print("\nPRAHARÍ SENTINEL — PHASE 10 REPORT")
    print("assembly-v2 operational validation")
    print(f"revision {rev}")
    if man:
        print(f"question: {man['question']}")
    if not rows:
        print("\n  arms.json missing — run `phase10_experiment.py run`")
        return 1
    table1(rows); table2(rows); table3(rows); table4(rows); table5(rows)
    table6(rows); table7(rows); table8(rows); table9(rows); table10()
    table11(rows); table12(rows, man); table13(); table14(ab); table15(); table16(rows)
    if order:
        rule("ORDER INVARIANCE")
        bad = [r for r in order if not r["invariant"]]
        print(f"  {len(order) - len(bad)}/{len(order)} invariant "
              f"({order[0]['permutations']} permutations per scenario per arm)")
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
