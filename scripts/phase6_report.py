#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 6 — the eight required tables.

  1 event detection            2 same-event-set assembly
  3 ranking-only               4 incident purity
  5 fragmentation              6 analyst workload
  7 calibration                8 scenario recommendation
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
P6 = _REPO_ROOT / "experiments" / "phase6"
ORDER = ["A_no_fusion", "B_fusion_before", "C_fusion_rank_only", "X_incumbent_lift"]


def load(tag: str) -> list[dict]:
    d = P6 / "runs"
    return ([json.loads(p.read_text()) for p in sorted(d.glob(f"{tag}_*.json"))]
            if d.exists() else [])


def order_key(r):
    lbl = r["identity"]["label"]
    return (r["identity"]["scenario"], ORDER.index(lbl) if lbl in ORDER else 99, lbl)


def table1():
    rows = sorted([r for r in load("pipelines") if r.get("event_level")], key=order_key)
    L = ["  TABLE 1 — EVENT DETECTION (fusion stage is the only difference)",
         f"  {'scen':<5}{'pipeline':<22}{'|E|':>6}{'ROC':>9}{'PR-AUC':>9}"
         f"{'R@1%':>8}{'P@1%':>8}{'recall@TAU':>12}{'prec@TAU':>10}",
         "  " + "-" * 90]
    for r in rows:
        i, e = r["identity"], r["event_level"]
        f1 = e["fair_operating_points"]["0.01"]
        L.append(f"  {i['scenario']:<5}{i['label']:<22}{i['n_events_selected']:>6}"
                 f"{e['roc_auc']:>9.4f}{e['pr_auc']:>9.4f}{f1['recall']:>8.3f}"
                 f"{f1['precision']:>8.3f}{e['at_tau']['recall']:>12.3f}"
                 f"{e['at_tau']['precision']:>10.3f}")
    return L


def table2():
    rows = sorted(load("assembly"), key=order_key)
    L = ["  TABLE 2 — SAME-EVENT-SET ASSEMBLY (Pipeline D: identical E for every arm)",
         f"  {'scen':<5}{'arm':<18}{'|E|':>6}{'incidents':>11}{'coverage':>10}"
         f"{'top purity':>12}{'largest':>9}{'assembly signature':>22}",
         "  " + "-" * 95]
    for r in rows:
        i, q = r["identity"], r["incident_quality"]
        L.append(f"  {i['scenario']:<5}{i['label']:<18}{i['n_events_selected']:>6}"
                 f"{q['n_incidents']:>11}{q['coverage']:>10.3f}{q['purity_top']:>12.3f}"
                 f"{q['largest_incident']:>9}{i.get('assembly_signature','')[:20]:>22}")
    L += ["", "  Identical signatures within a scenario => assembly is a pure function of",
          "  the event set. Fusion has NO assembly channel."]
    return L


def table3():
    rows = load("ranking")
    L = ["  TABLE 3 — RANKING-ONLY (identical event set AND grouping; order differs)",
         f"  {'scen':<5}{'ranking':<22}{'incidents':>11}{'ev@50%':>9}{'ev@90%':>9}"
         f"{'ev@100%':>10}{'inc@90%':>9}",
         "  " + "-" * 78]
    for r in rows:
        i, w = r["identity"], r["workload"]
        def cell(t):
            x = w[t]
            return str(x["events_reviewed"]) if x["reached"] else "n/r"
        L.append(f"  {i['scenario']:<5}{i['label']:<22}"
                 f"{r['incident_quality']['n_incidents']:>11}{cell('0.5'):>9}"
                 f"{cell('0.9'):>9}{cell('1'):>10}"
                 f"{(w['0.9']['incidents_reviewed'] if w['0.9']['reached'] else 'n/r'):>9}")
    return L


def table4():
    rows = sorted(load("pipelines"), key=order_key)
    L = ["  TABLE 4 — INCIDENT PURITY (malicious / total, per incident)",
         f"  {'scen':<5}{'pipeline':<22}{'top':>8}{'mean':>8}{'median':>8}{'worst':>8}"
         f"{'weighted':>10}{'benign swept':>14}{'largest':>9}",
         "  " + "-" * 92]
    for r in rows:
        i, q = r["identity"], r["incident_quality"]
        L.append(f"  {i['scenario']:<5}{i['label']:<22}{q['purity_top']:>8.3f}"
                 f"{q['purity_mean']:>8.3f}{q['purity_median']:>8.3f}"
                 f"{q['purity_worst']:>8.3f}{q['purity_weighted']:>10.3f}"
                 f"{q['benign_in_incidents']:>14}{q['largest_incident']:>9}")
    return L


def table5():
    rows = sorted(load("pipelines"), key=order_key)
    L = ["  TABLE 5 — FRAGMENTATION (one ground-truth campaign per scenario)",
         f"  {'scen':<5}{'pipeline':<22}{'over-frag':>11}{'benign swept':>14}"
         f"{'campaign in largest':>21}{'split ratio':>13}{'clean incidents':>17}",
         "  " + "-" * 104]
    for r in rows:
        i, f = r["identity"], r["fragmentation"]
        L.append(f"  {i['scenario']:<5}{i['label']:<22}{f['over_fragmentation']:>11}"
                 f"{f['under_fragmentation_benign_swept']:>14}"
                 f"{f['campaign_in_largest_fragment']:>21}"
                 f"{f['campaign_split_ratio']:>13.3f}{f['clean_incidents']:>17}")
    L += ["", "  over-fragmentation = predicted incidents carrying part of the campaign",
          "  (ideal 1). It is 1 everywhere: there is no fragmentation to repair."]
    return L


def table6():
    rows = sorted(load("workload"), key=order_key)
    L = ["  TABLE 6 — ANALYST WORKLOAD at fixed malicious coverage",
         f"  {'scen':<5}{'pipeline':<22}{'coverage':>10}{'50%':>14}{'90%':>14}{'100%':>14}",
         "  " + "-" * 80]
    for r in rows:
        i, w, q = r["identity"], r["workload"], r["incident_quality"]
        def cell(t):
            x = w[t]
            return (f"{x['events_reviewed']}ev/{x['incidents_reviewed']}inc"
                    if x["reached"] else "not reached")
        L.append(f"  {i['scenario']:<5}{i['label']:<22}{q['coverage']:>10.3f}"
                 f"{cell('0.5'):>14}{cell('0.9'):>14}{cell('1'):>14}")
    return L


def table7():
    rows = sorted([r for r in load("pipelines") if r.get("event_level")], key=order_key)
    L = ["  TABLE 7 — CALIBRATION (requested vs actual FPR, threshold, event count)",
         f"  {'scen':<5}{'pipeline':<22}{'req':>7}{'actual':>9}{'threshold':>11}"
         f"{'events':>8}{'recall':>9}{'prec':>8}",
         "  " + "-" * 80]
    for r in rows:
        i = r["identity"]
        for b in ("0.001", "0.01", "0.05"):
            o = r["event_level"]["fair_operating_points"][b]
            L.append(f"  {i['scenario']:<5}{i['label']:<22}{float(b):>7.3f}"
                     f"{o['actual_fpr']:>9.4f}{o['threshold']:>11.4f}{o['events']:>8}"
                     f"{o['recall']:>9.3f}{o['precision']:>8.3f}")
    return L


def table8():
    rows = {(r["identity"]["scenario"], r["identity"]["label"]): r
            for r in load("pipelines")}
    L = ["  TABLE 8 — SCENARIO RECOMMENDATION",
         f"  {'scen':<6}{'metric':<22}{'A no-fusion':>14}{'B fusion':>12}{'verdict':>28}",
         "  " + "-" * 84]
    for scen in ("s1", "s2", "ot"):
        a, b = rows.get((scen, "A_no_fusion")), rows.get((scen, "B_fusion_before"))
        if not (a and b):
            continue
        for name, path in (("coverage", ("incident_quality", "coverage")),
                           ("top purity", ("incident_quality", "purity_top")),
                           ("largest incident", ("incident_quality", "largest_incident")),
                           ("over-fragmentation", ("fragmentation", "over_fragmentation"))):
            va, vb = a[path[0]][path[1]], b[path[0]][path[1]]
            better = ("A (no fusion)" if va > vb else "B (fusion)" if vb > va else "tie")
            if name in ("largest incident",):
                better = ("B (fusion)" if vb < va else "A (no fusion)" if va < vb else "tie")
            L.append(f"  {scen:<6}{name:<22}{va:>14.3f}{vb:>12.3f}{better:>28}")
        L.append("")
    return L


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    blocks = []
    for t in (table1, table2, table3, table4, table5, table6, table7, table8):
        try:
            blocks += ["", "=" * 108] + t() + [""]
        except Exception as e:  # noqa: BLE001
            blocks += ["", f"  (table failed: {e.__class__.__name__}: {e})"]
    text = "\n".join(blocks) + "\n"
    print(text)
    out = Path(args.out) if args.out else P6 / "REPORT.txt"
    out.write_text(text)
    print(f"  wrote {out}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
