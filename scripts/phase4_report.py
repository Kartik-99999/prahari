#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 4 — the nine required tables.

  1 relation attribution        2 full vs pruned topology
  3 GCN vs non-ML fusion        4 real vs random vs degree-preserving
  5 sparsification curve        6 operational precision/recall
  7 calibration                 8 efficiency
  9 OT motif analysis

Deterministic arms are reported as single runs (and labelled as deterministic);
neural arms are reported as mean ± sd over seeds, never a single lucky seed.
"""

from __future__ import annotations

import argparse
import json
import statistics as st
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
P4 = _REPO_ROOT / "experiments" / "phase4"


def load(tag: str | None = None) -> list[dict]:
    d = P4 / "runs"
    if not d.exists():
        return []
    out = [json.loads(p.read_text()) for p in sorted(d.glob("*.json"))]
    return [r for r in out if tag is None or r["identity"].get("tag") == tag]


def group(rows, key):
    g = {}
    for r in rows:
        g.setdefault(key(r), []).append(r)
    return g


def agg(rows, fn):
    v = [fn(r) for r in rows if fn(r) is not None]
    if not v:
        return None
    return {"mean": st.mean(v), "sd": st.pstdev(v) if len(v) > 1 else 0.0, "n": len(v)}


def cell(a, p=3):
    if not a:
        return "    -   "
    return f"{a['mean']:.{p}f}" + (f"±{a['sd']:.{p}f}" if a["n"] > 1 else "")


def m_(r, *path):
    x = r["metrics"]
    for k in path:
        x = x[k]
    return x


def table1() -> list[str]:
    rows = load("relations")
    L = ["  TABLE 1 — RELATION ATTRIBUTION (deterministic non-ML fusion on each pivot subset)",
         f"  {'relation subset':<24}{'fusion':<20}{'edges':>8}{'ROC':>8}{'PR-AUC':>9}"
         f"{'R@1%':>8}{'P@1%':>8}{'incident':>11}{'inc prec':>10}",
         "  " + "-" * 106]
    for k, rs in group(rows, lambda r: r["identity"]["label"]).items():
        r = rs[0]
        sub, fus = k.split("|", 1)
        ds = m_(r, "downstream_frozen")
        f1 = m_(r, "fair_operating_points", "0.01")
        L.append(f"  {sub:<24}{fus:<20}{r['identity']['n_edges']:>8}"
                 f"{m_(r,'roc_auc'):>8.4f}{m_(r,'pr_auc'):>9.4f}"
                 f"{f1['recall']:>8.3f}{f1['precision']:>8.3f}"
                 f"{ds['top_recall_n']:>8}/{ds['n_malicious']:<2}{ds['top_precision']:>10.3f}")
    return L


def table2() -> list[str]:
    stats = json.loads((P4 / "graph_stats.json").read_text()) if (P4 / "graph_stats.json").exists() else {}
    L = ["  TABLE 2 — HOST DOMINANCE: full vs pruned topology",
         f"  {'graph':<22}{'edges':>8}{'host%':>8}{'deg mean':>10}{'deg max':>9}"
         f"{'comps':>7}{'entropy':>9}{'mal-nbr':>9}{'ben-nbr':>9}{'enrich':>8}",
         "  " + "-" * 99]
    for k, v in stats.items():
        et = v.get("edge_types", {})
        tot = max(1, sum(et.values()))
        hostpct = 100 * sum(c for t, c in et.items() if "host" in t.split("+")) / tot
        mn = v.get("malicious_neighbour_malicious_frac")
        bn = v.get("benign_neighbour_malicious_frac")
        en = (mn / bn) if (mn and bn) else None
        L.append(f"  {k.split(':')[-1]:<22}{v['n_edges']:>8}{hostpct:>7.1f}%"
                 f"{v['degree_mean']:>10.1f}{v['degree_max']:>9}{v['n_components']:>7}"
                 f"{v['relation_entropy_bits']:>9.3f}"
                 f"{(mn if mn is not None else float('nan')):>9.4f}"
                 f"{(bn if bn is not None else float('nan')):>9.4f}"
                 f"{(en if en else float('nan')):>8.1f}x")
    return L


def table3() -> list[str]:
    rows = load("fusion")
    L = ["  TABLE 3 — GCN vs NON-ML GRAPH FUSION (same graph, same inputs)",
         f"  {'graph':<16}{'fusion':<22}{'ROC':>16}{'PR-AUC':>16}{'incident':>11}"
         f"{'inc prec':>16}{'params':>8}",
         "  " + "-" * 106]
    for k, rs in sorted(group(rows, lambda r: r["identity"]["label"]).items()):
        gname, fus = (k.split("|", 1) + [""])[:2] if "|" in k else (k, "-")
        roc = agg(rs, lambda r: m_(r, "roc_auc"))
        pr = agg(rs, lambda r: m_(r, "pr_auc"))
        ir = agg(rs, lambda r: m_(r, "downstream_frozen", "top_recall_n"))
        ip = agg(rs, lambda r: m_(r, "downstream_frozen", "top_precision"))
        nm = m_(rs[0], "downstream_frozen", "n_malicious")
        params = rs[0]["efficiency"].get("trainable_parameters", 0)
        irs = f"{ir['mean']:.1f}/{nm}" if ir else "-"
        L.append(f"  {gname:<16}{fus:<22}{cell(roc,4):>16}{cell(pr,4):>16}{irs:>11}"
                 f"{cell(ip):>16}{params:>8}")
    return L


def table4() -> list[str]:
    rows = load("controls")
    L = ["  TABLE 4 — REAL vs RANDOM vs DEGREE-PRESERVING vs RELATION-PRESERVING",
         f"  {'graph':<14}{'topology':<24}{'ROC':>16}{'PR-AUC':>16}{'incident':>11}{'inc prec':>16}",
         "  " + "-" * 97]
    for k, rs in sorted(group(rows, lambda r: r["identity"]["label"]).items()):
        parts = k.split("|")
        roc = agg(rs, lambda r: m_(r, "roc_auc"))
        pr = agg(rs, lambda r: m_(r, "pr_auc"))
        ir = agg(rs, lambda r: m_(r, "downstream_frozen", "top_recall_n"))
        ip = agg(rs, lambda r: m_(r, "downstream_frozen", "top_precision"))
        nm = m_(rs[0], "downstream_frozen", "n_malicious")
        irs = f"{ir['mean']:.1f}/{nm}" if ir else "-"
        L.append(f"  {parts[0]:<14}{parts[1]:<24}{cell(roc,4):>16}{cell(pr,4):>16}"
                 f"{irs:>11}{cell(ip):>16}")
    return L


def table5() -> list[str]:
    rows = load("sparsify")
    L = ["  TABLE 5 — SPARSIFICATION CURVE (deterministic deletion rules)",
         f"  {'rule':<18}{'keep':>7}{'edges':>9}{'ROC':>9}{'PR-AUC':>9}{'R@1%':>8}"
         f"{'P@1%':>8}{'incident':>11}{'inc prec':>10}",
         "  " + "-" * 90]
    def order(k):
        rule, keep = k.split("|")
        return (rule, -int(keep.replace("keep", "")))
    for k in sorted({r["identity"]["label"] for r in rows}, key=order):
        rs = [r for r in rows if r["identity"]["label"] == k]
        r = rs[0]
        rule, keep = k.split("|")
        ds = m_(r, "downstream_frozen")
        f1 = m_(r, "fair_operating_points", "0.01")
        L.append(f"  {rule:<18}{keep.replace('keep',''):>6}%{r['identity']['n_edges']:>9}"
                 f"{m_(r,'roc_auc'):>9.4f}{m_(r,'pr_auc'):>9.4f}{f1['recall']:>8.3f}"
                 f"{f1['precision']:>8.3f}{ds['top_recall_n']:>8}/{ds['n_malicious']:<2}"
                 f"{ds['top_precision']:>10.3f}")
    return L


def table6() -> list[str]:
    rows = load("fusion") + load("select_final")
    L = ["  TABLE 6 — OPERATIONAL PRECISION/RECALL (FROZEN downstream, TAU unchanged)",
         f"  {'arm':<34}{'malicious':>11}{'incident sz':>13}{'false pos':>11}"
         f"{'inc prec':>10}{'weak rec':>10}{'alerts':>8}",
         "  " + "-" * 98]
    for k, rs in sorted(group(rows, lambda r: r["identity"]["label"]).items()):
        ir = agg(rs, lambda r: m_(r, "downstream_frozen", "top_recall_n"))
        sz = agg(rs, lambda r: m_(r, "downstream_frozen", "top_size"))
        ip = agg(rs, lambda r: m_(r, "downstream_frozen", "top_precision"))
        wk = agg(rs, lambda r: m_(r, "downstream_frozen", "weak_recovered"))
        al = agg(rs, lambda r: m_(r, "frozen_operating_point", "alerts"))
        nm = m_(rs[0], "downstream_frozen", "n_malicious")
        if not (ir and sz):
            continue
        irs = f"{ir['mean']:.1f}/{nm}"
        L.append(f"  {k:<34}{irs:>11}"
                 f"{sz['mean']:>13.0f}{sz['mean']-ir['mean']:>11.0f}{cell(ip):>10}"
                 f"{wk['mean']:>10.1f}{al['mean']:>8.0f}")
    return L


def table7() -> list[str]:
    rows = load("fusion") + load("select_final")
    L = ["  TABLE 7 — CALIBRATION (requested vs ACTUAL FPR, threshold, alerts)",
         f"  {'arm':<32}{'req':>7}{'actual':>9}{'threshold':>11}{'alerts':>8}"
         f"{'recall':>9}{'prec':>8}{'ECE':>8}",
         "  " + "-" * 92]
    for k, rs in sorted(group(rows, lambda r: r["identity"]["label"]).items()):
        r = rs[0]
        for b in ("0.001", "0.01", "0.05"):
            o = m_(r, "fair_operating_points", b)
            L.append(f"  {k[:31]:<32}{float(b):>7.3f}{o['actual_fpr']:>9.4f}"
                     f"{o['threshold']:>11.4f}{o['alerts']:>8}{o['recall']:>9.3f}"
                     f"{o['precision']:>8.3f}{m_(r,'calibration','ece'):>8.3f}")
    return L


def table8() -> list[str]:
    rows = load("fusion") + load("depth")
    L = ["  TABLE 8 — EFFICIENCY",
         f"  {'arm':<34}{'edges':>9}{'params':>9}{'train s':>10}{'infer s':>10}{'det?':>7}",
         "  " + "-" * 80]
    for k, rs in sorted(group(rows, lambda r: r["identity"]["label"]).items()):
        e = rs[0]["efficiency"]
        det = "yes" if e.get("deterministic") else "no"
        L.append(f"  {k[:33]:<34}{rs[0]['identity']['n_edges']:>9}"
                 f"{e.get('trainable_parameters',0):>9}"
                 f"{e.get('train_seconds',0.0):>10.3f}{e.get('inference_seconds',0.0):>10.4f}"
                 f"{det:>7}")
    return L


def table9() -> list[str]:
    p = P4 / "motifs.json"
    if not p.exists():
        return ["  TABLE 9 — motif analysis not run"]
    d = json.loads(p.read_text())
    L = ["  TABLE 9 — OT MOTIF ANALYSIS (descriptive; never a classifier)"]
    for variant, v in d.items():
        L += ["", f"  scenario ot.{variant} — {v['totals']['malicious']} malicious "
                   f"of {v['totals']['events']} events"]
        for key, title in (("user_host", "user -> host"),
                           ("user_host_plc", "user -> host -> PLC"),
                           ("host_plc_write", "host -> PLC (write?)")):
            L.append(f"    {title}:")
            for r in v[key][:6]:
                L.append(f"      {r['motif']:<54} mal={r['malicious']:<4} "
                         f"ben={r['benign']:<5} share={r['malicious_share']:.3f}")
    return L


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    blocks: list[str] = []
    for t in (table1, table2, table3, table4, table5, table6, table7, table8, table9):
        try:
            blocks += ["", "=" * 110] + t() + [""]
        except Exception as e:  # noqa: BLE001
            blocks += ["", f"  (table failed: {e.__class__.__name__}: {e})"]
    text = "\n".join(blocks) + "\n"
    print(text)
    out = Path(args.out) if args.out else P4 / "REPORT.txt"
    out.write_text(text)
    print(f"  wrote {out}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
