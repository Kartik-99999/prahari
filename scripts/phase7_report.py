#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 7 — TABLES 1-11 from the persisted artifacts.

Reads only what the experiment runs wrote. It computes no new science, so the
report cannot disagree with the runs it summarises.

  python scripts/phase7_report.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

OUT = _REPO_ROOT / "experiments" / "phase7"
SCEN = ("s1", "s2", "ot")
ARMS = (("A_no_fusion", "no_fusion"), ("B_fusion", "fusion"))


def _load(name: str):
    p = OUT / name
    if not p.exists():
        return None
    return json.loads(p.read_text())


def rule(title: str) -> None:
    print(f"\n{title}\n{'=' * len(title)}")


# --------------------------------------------------------------------------
def table1(ws) -> None:
    rule("TABLE 1 — weak-signal recovery by RAW UEBA percentile bucket")
    print("  Buckets are defined on the RAW anomaly percentile ONLY, declared in")
    print("  packages/research/weak_signal/analysis.py before any result was seen.")
    for s in SCEN:
        v = ws.get(s)
        if not v:
            continue
        print(f"\n  [{s}]  selected |E|={v['selected']['no_fusion']} both arms")
        print(f"    {'raw bucket':<14}{'events':>8}{'mal':>6}{'det A':>7}{'det B':>7}"
              f"{'recovered':>11}{'lost':>6}{'benign+':>9}{'benign-':>9}")
        for b in v["buckets"]:
            print(f"    {b['bucket']:<14}{b['events']:>8}{b['malicious']:>6}"
                  f"{b['detected_no_fusion']:>7}{b['detected_fusion']:>7}"
                  f"{b['recovered_by_fusion']:>11}{b['lost_by_fusion']:>6}"
                  f"{b['benign_added_by_fusion']:>9}{b['benign_removed_by_fusion']:>9}")
        tot_r = sum(b["recovered_by_fusion"] for b in v["buckets"])
        tot_l = sum(b["lost_by_fusion"] for b in v["buckets"])
        print(f"    {'TOTAL':<14}{'':>8}{'':>6}{'':>7}{'':>7}{tot_r:>11}{tot_l:>6}")


def table2(ws) -> None:
    rule("TABLE 2 — fusion GAIN / fusion LOSS events (post-hoc explanation only)")
    print("  Nothing in this table is fed back into any model.")
    for s in SCEN:
        v = ws.get(s)
        if not v:
            continue
        g = v["gain_loss"]
        print(f"\n  [{s}] gained {g['n_gained']} (mal {g['malicious_gained']}, "
              f"benign {g['benign_gained']}) | lost {g['n_lost']} "
              f"(mal {g['malicious_lost']}, benign {g['benign_lost']}) | "
              f"net malicious {g['net_malicious']:+d}")
        rows = g["malicious_gained_events"] + g["malicious_lost_events"]
        if not rows:
            print("    no malicious event changed status — fusion moved benign events only")
            continue
        gained_ids = {r["event_id"] for r in g["malicious_gained_events"]}
        print(f"    {'event':<26}{'dir':<7}{'raw pct':>9}{'fused pct':>11}"
              f"{'deg':>5}{'nbr mean':>10}{'mal nbr':>9}")
        for r in rows[:24]:
            d = "GAIN" if r["event_id"] in gained_ids else "LOSS"
            nm = r["neighbour_anomaly_mean"]
            print(f"    {r['event_id'][:25]:<26}{d:<7}{r['raw_percentile']:>9.4f}"
                  f"{r['fused_percentile']:>11.4f}{r['degree']:>5}"
                  f"{(f'{nm:.4f}' if nm is not None else '-'):>10}"
                  f"{r['malicious_neighbours']:>9}")


def table3(ws) -> None:
    rule("TABLE 3 — marginal cost of fusion (extra FPs per extra TP)")
    print(f"  {'scenario':<10}{'coverage':>10}{'d reviewed':>12}{'d TP':>7}{'d FP':>7}"
          f"{'FP/extra TP':>13}  verdict")
    for s in SCEN:
        v = ws.get(s)
        if not v:
            continue
        for t, m in v["marginal_cost"].items():
            if not m.get("comparable"):
                print(f"  {s:<10}{t:>10}  NOT COMPARABLE")
                continue
            fp = m["fp_per_extra_tp"]
            print(f"  {s:<10}{t:>10}{m['delta_events_reviewed']:>+12d}"
                  f"{m['delta_true_positives']:>+7d}{m['delta_false_positives']:>+7d}"
                  f"{(f'{fp}' if fp is not None else 'n/a (0 extra TP)'):>13}  "
                  f"{m['verdict']}")


def table4(ws) -> None:
    rule("TABLE 4 — analyst cost to reach a MATCHED malicious coverage")
    print(f"  {'scenario':<8}{'target':>8}{'arm':>13}{'reviewed':>10}{'TP':>5}{'FP':>6}"
          f"{'precision':>11}{'FP/TP':>9}")
    for s in SCEN:
        v = ws.get(s)
        if not v:
            continue
        for t in v["matched_coverage"]["no_fusion"]:
            for lbl, key in ARMS:
                r = v["matched_coverage"][key][t]
                if not r.get("reached"):
                    print(f"  {s:<8}{t:>8}{lbl:>13}  TARGET NOT REACHED")
                    continue
                print(f"  {s:<8}{t:>8}{lbl:>13}{r['events_reviewed']:>10}"
                      f"{r['true_positives']:>5}{r['false_positives']:>6}"
                      f"{r['precision']:>11.4f}{r['fp_per_tp']:>9}")


# --------------------------------------------------------------------------
def _by(mc, comp, label, topo):
    for r in mc:
        i = r["identity"]
        if i["composition"] == comp and i["label"] == label and i["topology"] == topo:
            return r
    return None


def _comps(mc):
    seen = []
    for r in mc:
        c = r["identity"]["composition"]
        if c not in seen:
            seen.append(c)
    return seen


def table5(mc) -> None:
    rule("TABLE 5 — multi-campaign incident quality: fusion vs no-fusion")
    print(f"  {'composition':<38}{'arm':<13}{'inc':>5}{'cov':>7}{'purity':>8}"
          f"{'w.purity':>10}{'contam':>8}")
    for c in _comps(mc):
        for lbl, _ in ARMS:
            r = _by(mc, c, lbl, "real")
            if not r:
                continue
            q, cm = r["incident_quality"], r["campaign_metrics"]
            print(f"  {c:<38}{lbl:<13}{q['n_incidents']:>5}{q['coverage']:>7.3f}"
                  f"{q['purity_top']:>8.3f}{q.get('purity_weighted', 0):>10.3f}"
                  f"{cm['contamination_benign_events']:>8}")


def table6(mc) -> None:
    rule("TABLE 6 — campaign separation vs merging")
    print("  merged = predicted incidents containing BOTH campaigns.")
    print(f"  {'composition':<38}{'arm':<13}{'merged':>8}{'separation':>12}"
          f"{'mean frag':>11}{'max frag':>10}")
    for c in _comps(mc):
        for lbl, _ in ARMS:
            r = _by(mc, c, lbl, "real")
            if not r:
                continue
            m = r["campaign_metrics"]
            print(f"  {c:<38}{lbl:<13}{m['merged_incidents']:>8}"
                  f"{m['campaign_separation_rate']:>12.3f}"
                  f"{m['mean_fragmentation']:>11.2f}{m['max_fragmentation']:>10}")


def table7(mc) -> None:
    rule("TABLE 7 — per-campaign recall and fragmentation")
    print(f"  {'composition':<38}{'arm':<13}{'campaign':<10}{'events':>8}"
          f"{'recovered':>11}{'recall':>8}{'fragments':>11}")
    for c in _comps(mc):
        for lbl, _ in ARMS:
            r = _by(mc, c, lbl, "real")
            if not r:
                continue
            for cid, v in r["campaign_metrics"]["per_campaign"].items():
                print(f"  {c:<38}{lbl:<13}{cid:<10}{v['events']:>8}"
                      f"{v['recovered']:>11}{v['recall']:>8.3f}"
                      f"{v['fragmentation']:>11}")


def table8(mc) -> None:
    rule("TABLE 8 — analyst workload on multi-campaign streams")
    print("  Events and incidents an analyst must open to reach a coverage target.")
    print(f"  {'composition':<38}{'arm':<13}{'target':>8}{'incidents':>11}"
          f"{'events':>9}{'achieved':>10}")
    for c in _comps(mc):
        for lbl, _ in ARMS:
            r = _by(mc, c, lbl, "real")
            if not r:
                continue
            for t, w in r["workload"].items():
                if not w.get("reached"):
                    print(f"  {c:<38}{lbl:<13}{t:>8}   NOT REACHED")
                    continue
                print(f"  {c:<38}{lbl:<13}{t:>8}{w['incidents_reviewed']:>11}"
                      f"{w['events_reviewed']:>9}{w['coverage_achieved']:>10.3f}")
    print("\n  Malicious vs benign content of the incident set:")
    print(f"  {'composition':<38}{'arm':<13}{'incidents':>11}{'events in':>11}"
          f"{'malicious':>11}{'benign':>9}")
    for c in _comps(mc):
        for lbl, _ in ARMS:
            r = _by(mc, c, lbl, "real")
            if not r:
                continue
            q = r["incident_quality"]
            print(f"  {c:<38}{lbl:<13}{q['n_incidents']:>11}"
                  f"{q['events_in_incidents']:>11}{q['malicious_recovered']:>11}"
                  f"{q['benign_in_incidents']:>9}")


def table9(mask) -> None:
    rule("TABLE 9 — partial observation (mean ± sd over 5 seeds)")
    print("  Masking is uniform over ALL events and never consults ground truth.")
    import statistics as st
    key = {}
    for r in mask:
        key.setdefault((r["composition"], r["mask_fraction"], r["arm"]), []).append(r)
    print(f"  {'composition':<38}{'mask':>6}{'arm':<14}{'coverage':>18}"
          f"{'campaign recall':>20}{'merged':>8}")
    for (c, f, arm), rows in key.items():
        cov = [r["coverage"] for r in rows]
        cr = [r["campaign_recall"] for r in rows]
        mg = [r["merged_incidents"] for r in rows]
        print(f"  {c:<38}{f:>6.2f}{arm:<14}"
              f"{st.mean(cov):>12.3f}±{st.pstdev(cov):.3f}"
              f"{st.mean(cr):>14.3f}±{st.pstdev(cr):.3f}{st.mean(mg):>8.1f}")


def table10(mc) -> None:
    rule("TABLE 10 — topology controls on multi-campaign streams")
    print("  If the REAL graph carries campaign semantics, it must beat a random")
    print("  and a degree-preserving rewire. Same operator, same budget throughout.")
    print(f"  {'composition':<38}{'topology':<20}{'inc':>5}{'cov':>7}{'purity':>8}"
          f"{'merged':>8}{'contam':>8}")
    for c in _comps(mc):
        for topo in ("real", "random", "degree_preserving"):
            r = _by(mc, c, "B_fusion", topo)
            if not r:
                continue
            q, m = r["incident_quality"], r["campaign_metrics"]
            print(f"  {c:<38}{topo:<20}{q['n_incidents']:>5}{q['coverage']:>7.3f}"
                  f"{q['purity_top']:>8.3f}{m['merged_incidents']:>8}"
                  f"{m['contamination_benign_events']:>8}")
        best = max(
            (r for topo in ("random", "degree_preserving")
             if (r := _by(mc, c, "B_fusion", topo))),
            key=lambda r: r["incident_quality"]["purity_top"], default=None)
        real = _by(mc, c, "B_fusion", "real")
        if best and real:
            d = real["incident_quality"]["purity_top"] - best["incident_quality"]["purity_top"]
            v = ("REAL GRAPH EARNS ITS PLACE" if d > 0 else
                 "CORRUPTED GRAPH MATCHES OR BEATS REAL")
            print(f"  {'':<38}-> best control = "
                  f"{best['identity']['topology']}, purity delta {d:+.3f}: {v}")


def table11(man) -> None:
    rule("TABLE 11 — declared configuration and UNAVAILABLE results")
    print(f"  frozen operator      : {man['frozen_operator']}")
    print(f"  operator provenance  : {man['operator_source']}")
    print(f"  bucket basis         : {man['bucket_basis']}")
    print(f"  weak definitions     : {man['weak_signal_definitions']}")
    print(f"  coverage targets     : {man['coverage_targets']}")
    print(f"  mask fractions/seeds : {man['mask_fractions']} / {man['mask_seeds']}")
    print(f"  mask mechanism       : {man['mask_mechanism']}")
    print(f"  topology controls    : {man['topology_controls']}")
    print("\n  Declared compositions:")
    for c in man["compositions"]:
        print(f"    {c['composition_id']}")
        print(f"      {c['description']}")
        print(f"      rationale: {c['rationale']}")
    print("\n  UNAVAILABLE (reported, never fabricated):")
    for k, v in man["unavailable"].items():
        print(f"    {k}")
        for line in [v[i:i + 88] for i in range(0, len(v), 88)]:
            print(f"      {line}")



def table12(fx) -> None:
    rule("TABLE 12 — WHY campaigns merged (assembly mechanism, not outcome)")
    print("  assemble() merges in two stages: similarity components, then a")
    print("  meta-graph joining components that share a host/extip within the")
    print("  campaign window. Stage 2 is a connected-component operation, so a")
    print("  CHAIN of components can join two campaigns no single pair would.")
    for cid, v in fx.items():
        print(f"\n  [{cid}]  window={v['campaign_window_days']}d "
              f"key_kinds={v['key_kinds']}")
        for c, sp in v["campaign_true_span"].items():
            print(f"    campaign {c} spans {sp['lo']} .. {sp['hi']}")
        for arm, ex in v["arms"].items():
            print(f"    {arm}: {ex['n_stage1_components']} components, "
                  f"{ex['n_merged_incidents']} cross-campaign merge(s), "
                  f"mechanisms={ex['mechanisms'] or ['none']}")
            for m in ex["merged"]:
                for pth in m["paths"]:
                    extra = ("" if pth["mechanism"] != "bridged_by_benign"
                             else f" (smallest bridge = "
                                  f"{pth['smallest_bridge_events']} event)")
                    print(f"      {'->'.join(pth['between'])} "
                          f"len={pth['path_length']} {pth['mechanism']}{extra}")
                if m["stage1_mixed"]:
                    print(f"      {m['n_stage1_mixed_components']} similarity "
                          f"component(s) already held both campaigns")
            if ex["n_merged_incidents"]:
                print(f"      -> {ex['interpretation']}")


def main() -> int:
    ws = _load("weak_signal.json")
    mc = _load("multicampaign.json")
    mask = _load("masking.json")
    fx = _load("merge_forensics.json")
    man = _load("phase7_selection_manifest.json")

    print("\nPRAHARÍ SENTINEL — PHASE 7 REPORT")
    print("weak-signal recovery + multi-campaign attribution")
    if man:
        print(f"declared at revision {man['declared_at_revision'][:12]}, "
              f"operator {man['frozen_operator']} (frozen by Phase 5)")

    if ws:
        table1(ws); table2(ws); table3(ws); table4(ws)
    else:
        print("\n  weak_signal.json missing — run `phase7_experiment.py weak`")
    if mc:
        table5(mc); table6(mc); table7(mc); table8(mc)
    else:
        print("\n  multicampaign.json missing — run `phase7_experiment.py multi`")
    if mask:
        table9(mask)
    else:
        print("\n  masking.json missing — run `phase7_experiment.py mask`")
    if mc:
        table10(mc)
    if fx:
        table12(fx)
    if man:
        table11(man)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
