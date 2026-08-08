#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 3 — aggregate topology-attribution results.

Produces the seven required tables from the per-run manifests:

  1  all graph arms
  2  THE causal comparison: identity vs real vs degree-preserving
  3  edge-type ablations
  4  operational precision/recall trade-off (frozen downstream)
  5  calibration / requested-vs-actual FPR
  6  efficiency
  7  domain-specific summary

Distributions over seeds, never a single run.
"""

from __future__ import annotations

import argparse
import json
import statistics as st
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
P3 = _REPO_ROOT / "experiments" / "phase3"

ARM_ORDER = [
    "G8_pagerank", "G0_mlp_nograph", "G1_gcn_identity", "G2_gcn_real",
    "G3_gcn_random", "G4_gcn_degpreserve", "G7_real_no_anomaly",
]


def load_runs() -> list[dict]:
    d = P3 / "runs"
    return [json.loads(p.read_text()) for p in sorted(d.glob("*.json"))] if d.exists() else []


def agg(rows, fn):
    vals = [fn(r) for r in rows if fn(r) is not None]
    if not vals:
        return None
    return {"mean": st.mean(vals), "sd": st.pstdev(vals) if len(vals) > 1 else 0.0,
            "median": st.median(vals), "min": min(vals), "max": max(vals), "n": len(vals)}


def f(a, p=3):
    return "   -  " if not a else f"{a['mean']:.{p}f}±{a['sd']:.{p}f}"


def group(runs, key):
    out = {}
    for r in runs:
        out.setdefault(key(r), []).append(r)
    return out


def scen_arm(runs, tag=None):
    sel = [r for r in runs if tag is None or r["identity"].get("tag") == tag]
    return group(sel, lambda r: (r["identity"].get("scenario", "ton"),
                                 r["identity"]["label"]))


def order_arms(labels):
    known = [a for a in ARM_ORDER if a in labels]
    return known + sorted(x for x in labels if x not in known)


# --------------------------------------------------------------------------
def table1(runs) -> list[str]:
    L = ["  TABLE 1 — all graph arms (mean ± sd over seeds)",
         f"  {'scenario':<6}{'arm':<22}{'ROC-AUC':>15}{'PR-AUC':>15}"
         f"{'fair R@1%':>14}{'inc recall':>12}{'inc prec':>14}{'n':>4}",
         "  " + "-" * 104]
    ga = scen_arm(runs, "main")
    scen = sorted({k[0] for k in ga})
    for s in scen:
        for arm in order_arms([k[1] for k in ga if k[0] == s]):
            rs = ga[(s, arm)]
            roc = agg(rs, lambda r: r["metrics"]["roc_auc"])
            pr = agg(rs, lambda r: r["metrics"]["pr_auc"])
            fr = agg(rs, lambda r: r["metrics"]["fair_operating_points"]["0.01"]["recall"])
            ir = agg(rs, lambda r: r.get("downstream_frozen", {}).get("top_recall_n"))
            ip = agg(rs, lambda r: r.get("downstream_frozen", {}).get("top_precision"))
            nm = rs[0].get("downstream_frozen", {}).get("n_malicious")
            irs = f"{ir['mean']:.1f}/{nm}" if ir and nm else "   -  "
            L.append(f"  {s:<6}{arm:<22}{f(roc,4):>15}{f(pr,4):>15}{f(fr):>14}"
                     f"{irs:>12}{f(ip):>14}{roc['n'] if roc else 0:>4}")
        L.append("")
    return L


def table2(runs) -> list[str]:
    L = ["  TABLE 2 — THE CAUSAL COMPARISON: identity vs real vs degree-preserving",
         "  G2 >> G1 and G2 >> G4  =>  meaningful relational topology contributes",
         "  G2 ~= G1               =>  the gain is nonlinear representation capacity",
         "  G2 ~= G4               =>  topology is not semantically useful (degree only)",
         "  G2 <  G1               =>  graph propagation is actively harmful", "",
         f"  {'scenario':<6}{'metric':<12}{'G1 identity':>17}{'G2 real':>17}"
         f"{'G4 deg-preserve':>19}{'G2-G1':>10}{'G2-G4':>10}{'verdict':>26}",
         "  " + "-" * 117]
    ga = scen_arm(runs, "main")
    for s in sorted({k[0] for k in ga}):
        for name, fn in (("ROC-AUC", lambda r: r["metrics"]["roc_auc"]),
                         ("PR-AUC", lambda r: r["metrics"]["pr_auc"]),
                         ("fair R@1%", lambda r: r["metrics"]["fair_operating_points"]["0.01"]["recall"]),
                         ("inc recall", lambda r: r.get("downstream_frozen", {}).get("top_recall_n"))):
            g1 = agg(ga.get((s, "G1_gcn_identity"), []), fn)
            g2 = agg(ga.get((s, "G2_gcn_real"), []), fn)
            g4 = agg(ga.get((s, "G4_gcn_degpreserve"), []), fn)
            if not (g1 and g2 and g4):
                continue
            d21, d24 = g2["mean"] - g1["mean"], g2["mean"] - g4["mean"]
            sdmax = max(g1["sd"], g2["sd"], g4["sd"], 1e-9)
            if d21 > 2 * sdmax and d24 > 2 * sdmax:
                v = "topology contributes"
            elif abs(d21) <= 2 * sdmax:
                v = "~= identity (capacity)"
            elif abs(d24) <= 2 * sdmax:
                v = "~= degree-preserving"
            elif d21 < 0:
                v = "propagation HARMFUL"
            else:
                v = "mixed"
            L.append(f"  {s:<6}{name:<12}{f(g1,4):>17}{f(g2,4):>17}{f(g4,4):>19}"
                     f"{d21:>+10.4f}{d24:>+10.4f}{v:>26}")
        L.append("")
    return L


def table3(runs) -> list[str]:
    L = ["  TABLE 3 — edge-type ablations (relation family removed)",
         f"  {'scenario':<6}{'ablation':<24}{'ROC-AUC':>15}{'PR-AUC':>15}"
         f"{'fair R@1%':>13}{'inc recall':>12}{'edges':>9}",
         "  " + "-" * 96]
    ga = scen_arm(runs, "corrupt")
    for s in sorted({k[0] for k in ga}):
        base = [r for r in runs if r["identity"].get("scenario") == s
                and r["identity"]["label"] == "G2_gcn_real"]
        if base:
            roc = agg(base, lambda r: r["metrics"]["roc_auc"])
            pr = agg(base, lambda r: r["metrics"]["pr_auc"])
            fr = agg(base, lambda r: r["metrics"]["fair_operating_points"]["0.01"]["recall"])
            ir = agg(base, lambda r: r.get("downstream_frozen", {}).get("top_recall_n"))
            L.append(f"  {s:<6}{'(full graph G2)':<24}{f(roc,4):>15}{f(pr,4):>15}"
                     f"{f(fr):>13}{ir['mean'] if ir else 0:>12.1f}"
                     f"{base[0]['identity']['n_edges']:>9}")
        for arm in sorted({k[1] for k in ga if k[0] == s}):
            rs = ga[(s, arm)]
            roc = agg(rs, lambda r: r["metrics"]["roc_auc"])
            pr = agg(rs, lambda r: r["metrics"]["pr_auc"])
            fr = agg(rs, lambda r: r["metrics"]["fair_operating_points"]["0.01"]["recall"])
            ir = agg(rs, lambda r: r.get("downstream_frozen", {}).get("top_recall_n"))
            L.append(f"  {s:<6}{arm:<24}{f(roc,4):>15}{f(pr,4):>15}{f(fr):>13}"
                     f"{ir['mean'] if ir else 0:>12.1f}{rs[0]['identity']['n_edges']:>9}")
        L.append("")
    return L


def table4(runs) -> list[str]:
    L = ["  TABLE 4 — operational precision/recall trade-off (FROZEN downstream, TAU unchanged)",
         f"  {'scenario':<6}{'arm':<22}{'malicious found':>17}{'top incident':>14}"
         f"{'false pos':>11}{'precision':>12}{'frag':>7}{'weak rec':>10}",
         "  " + "-" * 100]
    ga = scen_arm(runs, "main")
    for s in sorted({k[0] for k in ga}):
        for arm in order_arms([k[1] for k in ga if k[0] == s]):
            rs = [r for r in ga[(s, arm)] if r.get("downstream_frozen")]
            if not rs:
                continue
            d = rs[0]["downstream_frozen"]
            tp = agg(rs, lambda r: r["downstream_frozen"]["top_recall_n"])
            sz = agg(rs, lambda r: r["downstream_frozen"]["top_size"])
            pr = agg(rs, lambda r: r["downstream_frozen"]["top_precision"])
            fg = agg(rs, lambda r: r["downstream_frozen"]["fragmentation"])
            wk = agg(rs, lambda r: r["downstream_frozen"]["weak_recovered"])
            fp = (sz["mean"] - tp["mean"]) if (sz and tp) else 0
            found = f"{tp['mean']:.1f}/{d['n_malicious']}"
            L.append(f"  {s:<6}{arm:<22}{found:>17}"
                     f"{sz['mean']:>14.0f}{fp:>11.0f}{pr['mean']:>12.3f}"
                     f"{fg['mean']:>7.1f}{wk['mean']:>10.1f}")
        L.append("")
    return L


def table5(runs) -> list[str]:
    L = ["  TABLE 5 — calibration: requested vs ACTUAL FPR (Phase 2 lesson, mandatory)",
         f"  {'scenario':<6}{'arm':<22}{'req FPR':>9}{'actual':>9}{'alerts':>9}"
         f"{'recall':>9}{'prec':>8}{'ECE':>8}{'Brier':>9}",
         "  " + "-" * 92]
    ga = scen_arm(runs, "main")
    for s in sorted({k[0] for k in ga}):
        for arm in order_arms([k[1] for k in ga if k[0] == s]):
            rs = ga[(s, arm)]
            for b in ("0.001", "0.01", "0.05"):
                ac = agg(rs, lambda r, b=b: r["metrics"]["fair_operating_points"][b]["actual_fpr"])
                al = agg(rs, lambda r, b=b: r["metrics"]["fair_operating_points"][b]["alerts"])
                rc = agg(rs, lambda r, b=b: r["metrics"]["fair_operating_points"][b]["recall"])
                pc_ = agg(rs, lambda r, b=b: r["metrics"]["fair_operating_points"][b]["precision"])
                ece = agg(rs, lambda r: r["metrics"]["calibration"]["ece"])
                br = agg(rs, lambda r: r["metrics"]["calibration"]["brier"])
                L.append(f"  {s:<6}{arm:<22}{float(b):>9.3f}{ac['mean']:>9.4f}"
                         f"{al['mean']:>9.0f}{rc['mean']:>9.3f}{pc_['mean']:>8.3f}"
                         f"{ece['mean']:>8.3f}{br['mean']:>9.4f}")
        L.append("")
    return L


def table6(runs) -> list[str]:
    L = ["  TABLE 6 — efficiency",
         f"  {'scenario':<6}{'arm':<22}{'params':>9}{'train s':>10}{'infer s':>10}"
         f"{'nodes/s':>12}{'RSS MB':>9}",
         "  " + "-" * 80]
    ga = scen_arm(runs, "main")
    for s in sorted({k[0] for k in ga}):
        for arm in order_arms([k[1] for k in ga if k[0] == s]):
            rs = ga[(s, arm)]
            e = [r["efficiency"] for r in rs]
            g = lambda k: st.mean([x[k] for x in e if isinstance(x.get(k), (int, float))]) \
                if any(isinstance(x.get(k), (int, float)) for x in e) else float("nan")  # noqa: E731
            L.append(f"  {s:<6}{arm:<22}{g('trainable_parameters'):>9.0f}"
                     f"{g('train_seconds'):>10.2f}{g('inference_seconds'):>10.4f}"
                     f"{g('nodes_per_second'):>12.0f}{g('peak_rss_mb'):>9.0f}")
        L.append("")
    return L


def table7(runs) -> list[str]:
    """Domain verdict measured against the STRONGEST control, not just identity.

    Comparing G2 only to G1 would credit topology for any smoothing effect: a
    random graph of the same size produces that too. Topology has earned a
    positive verdict only when the real graph beats identity AND random AND
    degree-preserving.
    """
    L = ["  TABLE 7 — domain-specific verdict (does topology help HERE?)",
         "  verdict compares G2 against the BEST control (identity / random / degree-preserving)",
         f"  {'domain':<26}{'G1 ident':>10}{'G3 random':>11}{'G4 degree':>11}"
         f"{'G2 real':>10}{'G2-best ctrl':>14}{'verdict':>30}",
         "  " + "-" * 112]
    names = {"s1": "PRAHARÍ APT (lateral)", "s2": "PRAHARÍ insider",
             "ot": "PRAHARÍ OT/Modbus", "ton": "TON_IoT (public)"}
    ga = scen_arm(runs)
    for s in sorted({k[0] for k in ga}):
        fn = lambda r: r["metrics"]["roc_auc"]  # noqa: E731
        g1 = agg(ga.get((s, "G1_gcn_identity"), []), fn)
        g2 = agg(ga.get((s, "G2_gcn_real"), []), fn)
        g3 = agg(ga.get((s, "G3_gcn_random"), []), fn)
        g4 = agg(ga.get((s, "G4_gcn_degpreserve"), []), fn)
        if not (g1 and g2):
            continue
        ctrls = [c for c in (g1, g3, g4) if c]
        best = max(ctrls, key=lambda c: c["mean"])
        d = g2["mean"] - best["mean"]
        sdmax = max([c["sd"] for c in ctrls] + [g2["sd"], 1e-9])
        v = ("topology HELPS" if d > 2 * sdmax
             else "no topology effect" if d >= -2 * sdmax else "topology HARMS")
        L.append(f"  {names.get(s, s):<26}{g1['mean']:>10.4f}"
                 f"{(g3['mean'] if g3 else float('nan')):>11.4f}"
                 f"{(g4['mean'] if g4 else float('nan')):>11.4f}"
                 f"{g2['mean']:>10.4f}{d:>+14.4f}{v:>30}")
    return L


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    runs = load_runs()
    if not runs:
        print("no Phase 3 runs found")
        return 1
    blocks: list[str] = []
    for t in (table1, table2, table3, table4, table5, table6, table7):
        blocks += ["", "=" * 110] + t(runs) + [""]
    text = "\n".join(blocks) + "\n"
    print(text)
    out = Path(args.out) if args.out else P3 / "REPORT.txt"
    out.write_text(text)
    print(f"  wrote {out}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
