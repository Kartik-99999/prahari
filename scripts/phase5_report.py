#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 5 — the ten required tables.

  1 s1 operator comparison       2 s2 operator comparison
  3 OT regression                4 global operator selected on validation
  5 real vs random topology      6 degree-stratified performance
  7 precision / false-positive   8 calibration
  9 efficiency                  10 relation ablation

Deterministic arms are single runs and labelled as such; topology controls are
averaged over seeds with sd.
"""

from __future__ import annotations

import argparse
import json
import statistics as st
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
P5 = _REPO_ROOT / "experiments" / "phase5"

ORDER = ["F0_anomaly_lift", "F_ueba_only", "F1_neighbour_mean", "F2_degree_norm_mass",
         "F3_neighbour_max", "F4_neighbour_median", "F5_weighted_blend",
         "F5b_symmetric_degree"]


def load(tag: str) -> list[dict]:
    d = P5 / "runs"
    return ([json.loads(p.read_text()) for p in sorted(d.glob(f"{tag}_*.json"))]
            if d.exists() else [])


def m_(r, *path):
    x = r["metrics"]
    for k in path:
        x = x[k]
    return x


def grp(rows, key):
    g = {}
    for r in rows:
        g.setdefault(key(r), []).append(r)
    return g


def agg(rows, fn):
    v = [fn(r) for r in rows]
    return {"mean": st.mean(v), "sd": st.pstdev(v) if len(v) > 1 else 0.0, "n": len(v)}


def cell(a, p=4):
    return f"{a['mean']:.{p}f}" + (f"±{a['sd']:.{p}f}" if a["n"] > 1 else "")


def _matrix_table(scen: str, title: str) -> list[str]:
    rows = [r for r in load("matrix") if r["identity"]["scenario"] == scen]
    if not rows:
        return [f"  {title} — not run"]
    L = [f"  {title}",
         f"  {'operator':<24}{'ROC':>9}{'PR-AUC':>9}{'R@0.1%':>9}{'R@1%':>8}{'R@5%':>8}"
         f"{'P@1%':>8}{'incident':>11}{'inc prec':>10}{'size':>7}",
         "  " + "-" * 105]
    by = {r["identity"]["operator"]: r for r in rows}
    for op in [o for o in ORDER if o in by]:
        r = by[op]
        ds = m_(r, "downstream_frozen")
        f = m_(r, "fair_operating_points")
        tag = "  <- INCUMBENT" if op == "F0_anomaly_lift" else (
            "  <- no fusion" if op == "F_ueba_only" else "")
        L.append(f"  {op:<24}{m_(r,'roc_auc'):>9.4f}{m_(r,'pr_auc'):>9.4f}"
                 f"{f['0.001']['recall']:>9.3f}{f['0.01']['recall']:>8.3f}"
                 f"{f['0.05']['recall']:>8.3f}{f['0.01']['precision']:>8.3f}"
                 f"{ds['top_recall_n']:>8}/{ds['n_malicious']:<2}"
                 f"{ds['top_precision']:>10.3f}{ds['top_size']:>7}{tag}")
    return L


def table1():
    return _matrix_table("s1", "TABLE 1 — s1 APT operator comparison (frozen graph, frozen TAU)")


def table2():
    return _matrix_table("s2", "TABLE 2 — s2 INSIDER operator comparison")


def table3():
    L = _matrix_table("ot", "TABLE 3 — OT regression check vs Phase 4")
    L += ["", "  Phase 4 reference (full graph): F0 ROC 0.8029 PR 0.0531 inc 4/30 prec 0.800",
          "                                  F2 ROC 0.9333 PR 0.6080 inc 20/30 prec 0.444",
          "  Phase 4 headline 27/30 was on the HOST-PRUNED graph, a different topology."]
    return L


def table4():
    p = P5 / "operator_selection_manifest.json"
    if not p.exists():
        return ["  TABLE 4 — selection not run"]
    man = json.loads(p.read_text())
    L = ["  TABLE 4 — OPERATOR SELECTION (dev scenarios only; frozen sets untouched)",
         f"    selection metric : {man['selection_metric']}",
         f"    dev seeds        : {man['dev_seeds']}",
         f"    excluded         : {', '.join(man['excluded_from_selection'])}",
         "",
         "    MODE B global ranking (mean criterion over s1+s2 dev):"]
    for k, v in man["mode_b_scores"].items():
        L.append(f"      {k:<24}{v:>8.4f}")
    L += [f"    MODE A per-scenario : {man['mode_a_per_scenario']}",
          f"    MODE B selected     : {man['mode_b_selected']}", ""]
    f = P5 / "final.json"
    if f.exists():
        L += ["    SINGLE frozen evaluation after freezing the operator:",
              f"    {'scenario':<6}{'why':<22}{'operator':<24}{'ROC':>9}{'PR-AUC':>9}"
              f"{'incident':>11}{'inc prec':>10}"]
        for r in json.loads(f.read_text())["results"]:
            ds = m_(r, "downstream_frozen")
            L.append(f"    {r['identity']['scenario']:<6}{r.get('_why',''):<22}"
                     f"{r['identity']['operator']:<24}{m_(r,'roc_auc'):>9.4f}"
                     f"{m_(r,'pr_auc'):>9.4f}{ds['top_recall_n']:>8}/{ds['n_malicious']:<2}"
                     f"{ds['top_precision']:>10.3f}")
    return L


def table5():
    rows = load("controls")
    if not rows:
        return ["  TABLE 5 — controls not run"]
    L = ["  TABLE 5 — REAL vs RANDOM vs DEGREE-PRESERVING topology",
         f"  {'scen':<5}{'operator':<24}{'topology':<20}{'ROC':>16}{'incident':>11}{'inc prec':>16}",
         "  " + "-" * 94]
    for k in sorted(grp(rows, lambda r: (r["identity"]["scenario"],
                                         r["identity"]["operator"],
                                         r["identity"]["topology"]))):
        v = grp(rows, lambda r: (r["identity"]["scenario"], r["identity"]["operator"],
                                 r["identity"]["topology"]))[k]
        roc = agg(v, lambda r: m_(r, "roc_auc"))
        ir = agg(v, lambda r: m_(r, "downstream_frozen", "top_recall_n"))
        ip = agg(v, lambda r: m_(r, "downstream_frozen", "top_precision"))
        nm = m_(v[0], "downstream_frozen", "n_malicious")
        L.append(f"  {k[0]:<5}{k[1]:<24}{k[2]:<20}{cell(roc):>16}"
                 f"{ir['mean']:>7.1f}/{nm:<3}{cell(ip,3):>16}")
    return L


def table6():
    p = P5 / "analysis.json"
    if not p.exists():
        return ["  TABLE 6 — analysis not run"]
    d = json.loads(p.read_text())
    L = ["  TABLE 6 — DEGREE-STRATIFIED recall @1% FPR, and score-distribution diagnosis"]
    for scen, v in d.items():
        g = v["degree_summary"]
        L += ["", f"  {scen}: mean degree {g['mean']} (malicious {g['malicious_mean_degree']}, "
                  f"benign {g['benign_mean_degree']}), isolated {g['isolated']}",
              f"    {'operator':<24}{'d0':>8}{'d1':>8}{'d2-5':>8}{'d6-20':>8}{'d>20':>8}"
              f"{'separation':>12}{'buried%':>9}"]
        for op in [o for o in ORDER if o in v["operators"]]:
            o = v["operators"][op]
            cells = ""
            for b in ("d0", "d1", "d2_5", "d6_20", "d20plus"):
                r = o["degree_strata"][b]["recall_at_1pct_fpr"]
                cells += f"{'   -   ' if r is None else f'{r:>8.3f}'}"
            s = o["score_distribution"]
            sep = s["separation"] if s["separation"] is not None else float("nan")
            bur = s["overlap_frac_mal_below_benign_p99"]
            bur = bur * 100 if bur is not None else float("nan")
            L.append(f"    {op:<24}{cells}{sep:>12.4f}{bur:>8.1f}%")
    L += ["", "  'buried%' = share of MALICIOUS events scoring below the benign 99th",
          "  percentile — i.e. events the operator pushes under a 1% FPR threshold."]
    return L


def table7():
    L = ["  TABLE 7 — PRECISION / FALSE-POSITIVE TRADE-OFF (frozen downstream)",
         f"  {'scen':<5}{'operator':<24}{'malicious':>11}{'incident sz':>12}"
         f"{'false pos':>11}{'inc prec':>10}{'frag':>6}{'weak rec':>10}{'alerts':>8}",
         "  " + "-" * 97]
    for r in load("matrix"):
        i, ds = r["identity"], m_(r, "downstream_frozen")
        L.append(f"  {i['scenario']:<5}{i['operator']:<24}"
                 f"{ds['top_recall_n']:>8}/{ds['n_malicious']:<2}{ds['top_size']:>12}"
                 f"{ds['top_size']-ds['top_recall_n']:>11}{ds['top_precision']:>10.3f}"
                 f"{ds['fragmentation']:>6}{ds['weak_recovered']:>10}"
                 f"{m_(r,'frozen_operating_point','alerts'):>8}")
    return L


def table8():
    L = ["  TABLE 8 — CALIBRATION (requested vs actual FPR, threshold, alerts)",
         f"  {'scen':<5}{'operator':<24}{'req':>7}{'actual':>9}{'threshold':>11}"
         f"{'alerts':>8}{'recall':>9}{'prec':>8}{'ECE':>8}{'Brier':>9}",
         "  " + "-" * 98]
    for r in load("matrix"):
        i = r["identity"]
        for b in ("0.001", "0.01", "0.05"):
            o = m_(r, "fair_operating_points", b)
            L.append(f"  {i['scenario']:<5}{i['operator']:<24}{float(b):>7.3f}"
                     f"{o['actual_fpr']:>9.4f}{o['threshold']:>11.4f}{o['alerts']:>8}"
                     f"{o['recall']:>9.3f}{o['precision']:>8.3f}"
                     f"{m_(r,'calibration','ece'):>8.3f}{m_(r,'calibration','brier'):>9.4f}")
    return L


def table9():
    L = ["  TABLE 9 — EFFICIENCY (all operators are zero-parameter and torch-free)",
         f"  {'scen':<5}{'operator':<24}{'nodes':>8}{'edges':>9}{'fusion s':>10}{'params':>8}",
         "  " + "-" * 66]
    for r in load("matrix"):
        i, e = r["identity"], r["efficiency"]
        L.append(f"  {i['scenario']:<5}{i['operator']:<24}{e['n_nodes']:>8}"
                 f"{e['n_edges']:>9}{e['fusion_seconds']:>10.3f}{e['parameters']:>8}")
    return L


def table10():
    rows = load("relations")
    if not rows:
        return ["  TABLE 10 — relation ablation not run"]
    L = ["  TABLE 10 — RELATION ABLATION for the selected global operator",
         f"  {'scen':<5}{'variant':<14}{'ROC':>9}{'PR-AUC':>9}{'R@1%':>8}"
         f"{'incident':>11}{'inc prec':>10}{'size':>7}{'edges':>9}",
         "  " + "-" * 84]
    for r in rows:
        i, ds = r["identity"], m_(r, "downstream_frozen")
        L.append(f"  {i['scenario']:<5}{i['topology']:<14}{m_(r,'roc_auc'):>9.4f}"
                 f"{m_(r,'pr_auc'):>9.4f}"
                 f"{m_(r,'fair_operating_points','0.01','recall'):>8.3f}"
                 f"{ds['top_recall_n']:>8}/{ds['n_malicious']:<2}"
                 f"{ds['top_precision']:>10.3f}{ds['top_size']:>7}{i['n_edges']:>9}")
    return L


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    blocks: list[str] = []
    for t in (table1, table2, table3, table4, table5, table6, table7, table8,
              table9, table10):
        try:
            blocks += ["", "=" * 110] + t() + [""]
        except Exception as e:  # noqa: BLE001
            blocks += ["", f"  (table failed: {e.__class__.__name__}: {e})"]
    text = "\n".join(blocks) + "\n"
    print(text)
    out = Path(args.out) if args.out else P5 / "REPORT.txt"
    out.write_text(text)
    print(f"  wrote {out}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
