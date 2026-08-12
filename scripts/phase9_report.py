#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 9 — TABLES 1-13 from the persisted artifacts.

Reads only what the experiment runs wrote; computes no new science.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

OUT = _REPO_ROOT / "experiments" / "phase9"
ARMS = ("A_current", "B_c1_only", "C_candidate_c1", "D_candidate_op3_c1")
SINGLE = ("s1", "s2", "ot")


def _load(n):
    p = OUT / n
    return json.loads(p.read_text()) if p.exists() else None


def rule(t):
    print(f"\n{t}\n{'=' * len(t)}")


def _by(cmp, s, a):
    for r in cmp:
        if r["identity"]["scenario"] == s and r["identity"]["arm"] == a:
            return r
    return None


def _scens(cmp):
    seen = []
    for r in cmp:
        s = r["identity"]["scenario"]
        if s not in seen:
            seen.append(s)
    return seen


def table1(tax) -> None:
    rule("TABLE 1 — stage-1 edge taxonomy")
    print("  Categories derive from the KINDS ACTUALLY SHARED — no invented semantics.")
    print(f"  {'scenario':<38}{'edges':>8}{'user':>8}{'host':>8}{'extip':>7}"
          f"{'proc/file':>11}{'multi':>8}{'== production?':>16}")
    for s, v in tax.items():
        t = v["taxonomy"]
        print(f"  {s:<38}{v['n_edges']:>8}{t['E1_user_only']:>8}"
              f"{t['E2_host_only']:>8}{t['E3_extip_only']:>7}"
              f"{t['E4_process_or_file_only']:>11}{t['E5_multiple_kinds']:>8}"
              f"{str(v['reproduces_production']):>16}")
    print("\n  active kinds per scenario (auto-detected insider mode):")
    for s, v in tax.items():
        print(f"    {s:<38}{v['active_kinds']}")


def table23(rc) -> None:
    for tbl, scen in (("TABLE 2", "MC2_overlapping_same_generator"),
                      ("TABLE 3", "MC3_shared_host_not_user_overlapping")):
        rule(f"{tbl} — {scen}: FIRST_CROSS_CAMPAIGN_EDGE")
        v = rc.get(scen)
        if not v:
            print("  not generated")
            continue
        f = v["first_cross_campaign_edge"]
        if not f:
            print("  no cross-campaign edge exists")
            continue
        for k in ("event_a", "event_b", "campaign_a", "campaign_b", "timestamp_a",
                  "timestamp_b", "timestamp_gap_hours", "shared_kinds",
                  "shared_host", "shared_user", "similarity_score", "threshold",
                  "category", "edge_reason", "individually_legal"):
            print(f"    {k:<22}{f.get(k)}")
        print(f"    {'note':<22}{f.get('individually_legal_note')}")


def table4(rc) -> None:
    rule("TABLE 4 — cross-campaign edge attribution")
    print(f"  {'scenario':<38}{'edges':>8}{'intra':>8}{'CROSS':>8}{'benign':>9}"
          f"{'cross rate':>12}  categories")
    for s, v in rc.items():
        u = v["summary"]
        print(f"  {s:<38}{u['n_edges']:>8}{u['intra_campaign_edges']:>8}"
              f"{u['cross_campaign_edges']:>8}{u['edges_touching_benign']:>9}"
              f"{u['cross_campaign_edge_rate']:>12.5f}  "
              f"{u['cross_campaign_categories'] or '-'}")


def table5(rc) -> None:
    rule("TABLE 5 — edge-cut analysis (minimum separating edge set)")
    print("  Ground truth is used for ANALYSIS ONLY; it never enters the assembler.")
    print(f"  {'scenario':<38}{'pair':<8}{'cut edges':>11}{'dominant entity':>22}"
          f"{'share':>8}  categories")
    for s, v in rc.items():
        for pair, c in v["edge_cuts"].items():
            if c.get("already_separate"):
                print(f"  {s:<38}{pair:<8}{'0 (already separate)':>11}")
                continue
            print(f"  {s:<38}{pair:<8}{c.get('n_cut_edges', 0):>11}"
                  f"{str(c.get('dominant_entity')):>22}"
                  f"{c.get('dominant_entity_share', 0) or 0:>8.3f}  "
                  f"{c.get('categories')}")


def table6(rc) -> None:
    rule("TABLE 6 — hub analysis")
    print(f"  {'scenario':<38}{'max deg':>9}{'median':>8}{'mean':>8}{'p95':>6}"
          f"{'bridging events':>17}{'of which benign':>17}")
    for s, v in rc.items():
        h = v["hubs"]
        print(f"  {s:<38}{h['max_degree']:>9}{h['median_degree']:>8}"
              f"{h['mean_degree']:>8}{h['p95_degree']:>6}"
              f"{h['n_events_bridging_campaigns']:>17}"
              f"{h['n_benign_events_bridging_campaigns']:>17}")
    print("\n  entities carrying cross-campaign edges:")
    for s, v in rc.items():
        e = v["hubs"]["entities_carrying_cross_campaign_edges"]
        if e:
            print(f"    {s:<38}{e}")


def table7(ab) -> None:
    rule("TABLE 7 — relation ablation and topology controls")
    print("  'intra lost' is legitimate connectivity destroyed; 'cross removed' is")
    print("  invalid connectivity eliminated. A good rule maximises one and not the other.")
    for s, v in ab.items():
        b = v["baseline"]
        if not b["cross_campaign_edges"] and s not in ("s1", "s2", "ot"):
            pass
        print(f"\n  [{s}]  kinds={v['active_kinds']}  edges={b['n_edges']} "
              f"intra={b['intra_campaign_edges']} cross={b['cross_campaign_edges']}")
        print(f"    {'variant':<26}{'edges':>8}{'intra kept':>12}{'cross kept':>12}"
              f"{'intra lost':>12}{'cross removed':>15}")
        for k, s2 in v["ablations"].items():
            print(f"    {k:<26}{s2['n_edges']:>8}{s2['intra_campaign_edges']:>12}"
                  f"{s2['cross_campaign_edges']:>12}"
                  f"{b['intra_campaign_edges'] - s2['intra_campaign_edges']:>12}"
                  f"{b['cross_campaign_edges'] - s2['cross_campaign_edges']:>15}")
        c = v.get("candidate")
        if c:
            print(f"    {'CANDIDATE E-ACTOR-INFRA':<26}{c['n_edges']:>8}"
                  f"{c['intra_campaign_edges']:>12}{c['cross_campaign_edges']:>12}"
                  f"{b['intra_campaign_edges'] - c['intra_campaign_edges']:>12}"
                  f"{b['cross_campaign_edges'] - c['cross_campaign_edges']:>15}")
        for k, s2 in v.get("controls", {}).items():
            print(f"    {'control ' + k:<26}{s2['n_edges']:>8}"
                  f"{s2['intra_campaign_edges']:>12}{s2['cross_campaign_edges']:>12}")


def table8(cmp) -> None:
    rule("TABLE 8 — current vs C1 vs candidate vs candidate+OP3")
    print("  Identical event set in every row. C1 MAX_SPAN frozen from Phase 8.")
    print(f"  {'scenario':<36}{'arm':<20}{'edges':>7}{'inc':>5}{'cov':>7}"
          f"{'w.pur':>7}{'mean pur':>10}{'max span':>10}{'viol':>6}")
    for s in _scens(cmp):
        for a in ARMS:
            r = _by(cmp, s, a)
            if not r:
                continue
            q, st = r["incident_quality"], r["stats"]
            print(f"  {s:<36}{a:<20}{r.get('n_stage1_edges', 0):>7}"
                  f"{q['n_incidents']:>5}{q['coverage']:>7.3f}"
                  f"{q['purity_weighted']:>7.3f}{q['purity_mean']:>10.3f}"
                  f"{st['max_incident_span_days']:>10.2f}"
                  f"{st['incident_violations_max_span']:>6}")


def table9(cmp) -> None:
    rule("TABLE 9 — fragmentation and merging")
    print(f"  {'scenario':<36}{'arm':<20}{'merged':>8}{'separation':>12}"
          f"  per-campaign recall/fragments")
    for s in _scens(cmp):
        if s in SINGLE:
            continue
        for a in ARMS:
            r = _by(cmp, s, a)
            if not r:
                continue
            m = r["campaign_metrics"]
            pc = "  ".join(f"{c}:{v['recall']:.2f}/f{v['fragmentation']}"
                           for c, v in m["per_campaign"].items())
            print(f"  {s:<36}{a:<20}{m['merged_incidents']:>8}"
                  f"{m['campaign_separation_rate']:>12.3f}  {pc}")


def table10(cmp) -> None:
    rule("TABLE 10 — contamination and purity")
    print(f"  {'scenario':<36}{'arm':<20}{'contam':>8}{'rate':>9}{'w.purity':>10}"
          f"{'mean pur':>10}{'incidents':>11}")
    for s in _scens(cmp):
        for a in ARMS:
            r = _by(cmp, s, a)
            if not r:
                continue
            m, q = r["campaign_metrics"], r["incident_quality"]
            print(f"  {s:<36}{a:<20}{m['contamination_benign_events']:>8}"
                  f"{m['contamination_rate']:>9.4f}{q['purity_weighted']:>10.3f}"
                  f"{q['purity_mean']:>10.3f}{q['n_incidents']:>11}")


def table11(cmp) -> None:
    rule("TABLE 11 — s1 / s2 / OT regression")
    print(f"  {'scenario':<8}{'arm':<20}{'inc':>5}{'coverage':>10}{'recall':>8}"
          f"{'w.purity':>10}{'contam':>8}{'max span':>10}")
    for s in SINGLE:
        for a in ARMS:
            r = _by(cmp, s, a)
            if not r:
                continue
            q, m, st = (r["incident_quality"], r["campaign_metrics"], r["stats"])
            rec = list(m["per_campaign"].values())[0]["recall"] if m["per_campaign"] else 0
            print(f"  {s:<8}{a:<20}{q['n_incidents']:>5}{q['coverage']:>10.3f}"
                  f"{rec:>8.3f}{q['purity_weighted']:>10.3f}"
                  f"{m['contamination_benign_events']:>8}"
                  f"{st['max_incident_span_days']:>10.2f}")


def table12(order) -> None:
    rule("TABLE 12 — input-order invariance")
    if not order:
        print("  order_invariance.json not generated")
        return
    bad = [r for r in order if not r["invariant"]]
    print(f"  {'scenario':<36}{'arm':<20}{'perms':>7}{'signatures':>12}{'verdict':>12}")
    for r in order:
        print(f"  {r['scenario']:<36}{r['arm']:<20}{r['permutations']:>7}"
              f"{r['distinct_signatures']:>12}"
              f"{'INVARIANT' if r['invariant'] else 'ORDER-DEP':>12}")
    print(f"\n  {len(order) - len(bad)}/{len(order)} invariant")


def table13() -> None:
    rule("TABLE 13 — adversarial stage-1 fixtures")
    print("  Implemented as deterministic unit fixtures in")
    print("  tests/test_phase9_stage1_similarity.py — see the §D and §E sections:")
    for x in ("same host / different actors", "same actor / different hosts",
              "shared file across actors", "shared extip across actors",
              "single-actor host", "unknown actor", "high-degree benign hub",
              "high-degree single-actor hub", "chain bridge across actors",
              "three-actor shared server", "identical timestamps",
              "missing entity", "isolated event", "duplicate entity sets",
              "entity present in every event (idf = 0)"):
        print(f"    - {x}")


def main() -> int:
    tax, rc = _load("taxonomy.json"), _load("rootcause.json")
    ab, cmp = _load("ablation.json"), _load("compare.json")
    order, man = _load("order_invariance.json"), _load("phase9_selection_manifest.json")
    rev = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=_REPO_ROOT,
                         capture_output=True, text=True).stdout.strip()
    print("\nPRAHARÍ SENTINEL — PHASE 9 REPORT")
    print("stage-1 similarity integrity")
    print(f"revision {rev}")
    if man:
        print(f"candidate {man['candidate_rule']} declared at "
              f"{man['declared_at_revision'][:12]}; parameters: {man['parameters']}")
    if tax:
        table1(tax)
    if rc:
        table23(rc); table4(rc); table5(rc); table6(rc)
    if ab:
        table7(ab)
    if cmp:
        table8(cmp); table9(cmp); table10(cmp); table11(cmp)
    table12(order)
    table13()
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
