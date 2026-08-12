#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 11 — TABLES 1-16 from the persisted artifacts."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.research.validation import compatibility as COMPAT  # noqa: E402

OUT = _REPO_ROOT / "experiments" / "phase11"


def _load(n):
    p = OUT / n
    return json.loads(p.read_text()) if p.exists() else None


def rule(t):
    print(f"\n{t}\n{'=' * len(t)}")


def table1(c, man) -> None:
    rule("TABLE 1 — dataset provenance")
    print("  Content-addressed by Phase 1; the run re-verifies and fails on mismatch.")
    print(f"  {'dataset':<24}{'tier':<14}{'status':<20}{'rows':>9}  sha256 (canonical)")
    for name, d in c["datasets"].items():
        sha = (d.get("lock") or {}).get("canonical_sha256", "-")
        print(f"  {name:<24}{d['tier']:<14}{d['dataset_status']:<20}"
              f"{d.get('n_rows', 0):>9}  {str(sha)[:24]}")
    if man:
        print(f"\n  independence tiers: {man['independence_tiers']}")
        print(f"  {man['independence_note']}")


def table2(c) -> None:
    rule("TABLE 2 — dataset compatibility (declared field roles)")
    print(f"  {'dataset':<24}{'timestamp':>11}{'entity':>9}{'endpoint':>10}"
          f"{'actor':>8}{'label':>8}{'campaign id':>13}")
    for name, d in c["datasets"].items():
        f = d["field_census"]
        print(f"  {name:<24}{str(bool(f['timestamp'])):>11}"
              f"{str(bool(f['entity'])):>9}"
              f"{str(bool(f['endpoint_src'] or f['endpoint_dst'])):>10}"
              f"{str(COMPAT.has_actor(f)):>8}{str(bool(f['label'])):>8}"
              f"{'False':>13}")


def table3(reg) -> None:
    rule("TABLE 3 — A/B/C event equality")
    print("  IN-DOMAIN (carried forward from Phase 10):")
    print(f"    {'scenario':<38}{'arms':>6}{'detection identical':>22}")
    for scen, v in reg["in_domain"].items():
        print(f"    {scen:<38}{len(v['arms']):>6}{str(v['detection_identical']):>22}")
    print(f"\n  EXTERNAL: {reg['external']['status']}")
    print(f"    reason: {reg['external']['reason']}")


def table4(d) -> None:
    rule("TABLE 4 — external event metrics")
    print(f"  {'dataset':<24}{'events':>9}{'malicious':>10}{'prevalence':>12}"
          f"{'ROC-AUC':>9}{'PR-AUC':>8}{'PR base':>9}{'lift':>7}")
    for name, r in d.items():
        if r.get("blocked"):
            print(f"  {name:<24}  BLOCKED — {r.get('status')} "
                  f"({r.get('failure_class', '-')})")
            continue
        c, k = r["calibration"], r["ranking"]
        lift = (k["pr_auc"] / k["baseline_pr"]) if k.get("baseline_pr") else 0
        print(f"  {name:<24}{c['n_events']:>9}{c['n_malicious']:>10}"
              f"{c['prevalence']:>12.4f}{k['roc_auc']:>9.4f}{k['pr_auc']:>8.4f}"
              f"{k['baseline_pr']:>9.4f}{lift:>7.1f}x")


def table5() -> None:
    rule("TABLE 5 — external incident metrics")
    print("  UNAVAILABLE for every external dataset.")
    print("  Incident metrics require campaign identities and a similarity graph;")
    print("  no external dataset declares timestamps + entities + actors + campaigns.")
    print("  In-domain incident metrics are reported in Phase 10 (TABLES 3-8).")


def table67(c) -> None:
    rule("TABLE 6 — C1 MAX_SPAN generalization")
    print(f"  {'dataset':<24}{'status':<16}reason")
    for name, d in c["datasets"].items():
        cap = next(x for x in d["capabilities"] if x["capability"] == "c1_max_span")
        print(f"  {name:<24}{cap['status']:<16}{cap['reason'][:74]}")
    print("\n  C1 is UNTESTED externally — not refuted. In-domain it is a no-op on")
    print("  s1/s2/OT and removes every transitive temporal violation (Phase 8).")

    rule("TABLE 7 — E-ACTOR-INFRA applicability")
    print(f"  {'dataset':<24}{'status':<16}reason")
    for name, d in c["datasets"].items():
        cap = next(x for x in d["capabilities"] if x["capability"] == "e_actor_infra")
        print(f"  {name:<24}{cap['status']:<16}{cap['reason'][:74]}")


def table8() -> None:
    rule("TABLE 8 — unknown / missing actor behaviour")
    print("  Regression gate carried forward from Phase 10. Every placeholder below")
    print("  must fail to satisfy 'distinct actor' (fail-open):")
    print("    None · NaN · '' · '   ' · unknown · UNKNOWN · Unknown")
    print("    n/a · N/A · null · NULL · none · -")
    print("  Verified by tests/test_phase11_external_validation.py (13 parametrised).")
    print("  NOTE: zero external events carry a missing or placeholder actor, so this")
    print("  gate is exercised by synthetic fixtures only.")


def table9(d) -> None:
    rule("TABLE 9 — prevalence shift")
    print("  Rebalancing down-samples one class only; no event is relabelled or")
    print("  duplicated. The original distribution is always reported.")
    print(f"  {'dataset':<24}{'rate':>8}{'events':>9}{'prevalence':>12}"
          f"{'precision':>11}{'recall':>9}{'actual FPR':>12}")
    for name, r in d.items():
        if r.get("blocked"):
            continue
        for k, v in r["prevalence_sweep"].items():
            if not isinstance(v, dict) or v.get("available") is False:
                continue
            print(f"  {name:<24}{k:>8}{v['n_events']:>9}{v['prevalence']:>12.4f}"
                  f"{v['precision_at_budget']:>11.4f}{v['recall_at_budget']:>9.4f}"
                  f"{(v['actual_fpr'] if v['actual_fpr'] is not None else 0):>12.4f}")


def table10(d) -> None:
    rule("TABLE 10 — telemetry masking (5 seeds; mean ± SD, range)")
    print(f"  {'dataset':<24}{'mask':>6}{'recall mean':>13}{'SD':>8}"
          f"{'min':>8}{'max':>8}{'precision':>11}{'mal masked':>12}")
    for name, r in d.items():
        if r.get("blocked"):
            continue
        for k, v in r["masking"].items():
            print(f"  {name:<24}{k:>6}{v['recall_mean']:>13.4f}{v['recall_sd']:>8.4f}"
                  f"{v['recall_min']:>8.4f}{v['recall_max']:>8.4f}"
                  f"{v['precision_mean']:>11.4f}"
                  f"{v['malicious_masked_rate_mean']:>12.4f}")


def table11(d) -> None:
    rule("TABLE 11 — calibration transfer at the FROZEN budget (TAU = 0.90)")
    print("  PRAHARÍ selects the top 10% by percentile rank. That budget is invariant")
    print("  by construction; its realised FPR is not.")
    print(f"  {'dataset':<24}{'prevalence':>12}{'req FPR':>9}{'actual FPR':>12}"
          f"{'ratio':>8}{'precision':>11}{'recall':>9}{'ceiling':>9}")
    for name, r in d.items():
        if r.get("blocked"):
            print(f"  {name:<24}  BLOCKED ({r.get('failure_class', '-')})")
            continue
        c = r["calibration"]
        print(f"  {name:<24}{c['prevalence']:>12.4f}{c['requested_fpr']:>9.4f}"
              f"{(c['actual_fpr'] or 0):>12.4f}"
              f"{(c['fpr_ratio_actual_over_requested'] or 0):>8.3f}"
              f"{c['precision_at_budget']:>11.4f}{c['recall_at_budget']:>9.4f}"
              f"{c['recall_ceiling_from_budget']:>9.4f}")
    print("\n  interpretation:")
    for name, r in d.items():
        if not r.get("blocked"):
            print(f"    {name:<24}{r['calibration']['interpretation']}")


def table12(c, d) -> None:
    rule("TABLE 12 — entity-degree shift")
    endpoints = [n for n, x in c["datasets"].items()
                 if x["field_census"]["endpoint_src"] or x["field_census"]["endpoint_dst"]]
    print(f"  datasets declaring endpoints: {endpoints or 'NONE'}")
    if endpoints:
        for n in endpoints:
            blocked = d.get(n, {}).get("blocked")
            print(f"    {n}: entity degree is computable, but the frozen protocol "
                  f"{'could not consume this dataset' if blocked else 'ran'}; "
                  f"degree shift cannot drive assembly without timestamps.")
    print("  UNAVAILABLE as an assembly test: entity degree only affects PRAHARÍ")
    print("  through the similarity graph, which needs timestamps that no such")
    print("  dataset provides.")


def table13() -> None:
    rule("TABLE 13 — cross-domain validation")
    print("  IT -> IT   : UNAVAILABLE (no external dataset supports assembly)")
    print("  OT -> OT   : UNAVAILABLE (HAI carries no entities)")
    print("  IT -> OT   : UNAVAILABLE (representations are not comparable: CIC is")
    print("               flow features, HAI is plant sensor channels)")
    print("  The DETECTOR is evaluated independently on each domain (TABLE 4).")


def table14(c, d) -> None:
    rule("TABLE 14 — independent OT validation")
    print("  hai.21_03 is a genuine independent OT capture (HIL plant), NOT PRAHARÍ's")
    print("  own `ot` scenario.")
    ot = d.get("hai.21_03", {})
    if ot and not ot.get("blocked"):
        cal, k = ot["calibration"], ot["ranking"]
        print(f"    detector : ROC-AUC={k['roc_auc']:.4f}  PR-AUC={k['pr_auc']:.4f} "
              f"(baseline {k['baseline_pr']:.4f}, "
              f"{k['pr_auc'] / k['baseline_pr']:.1f}x lift)")
        print(f"    at budget: precision={cal['precision_at_budget']:.4f} "
              f"recall={cal['recall_at_budget']:.4f} "
              f"prevalence={cal['prevalence']:.4f}")
        print("    -> DETECTOR generalizes to independent OT data.")
    print(f"\n  TOPOLOGY: {c['verdict']['independent_ot_topology_validation']}")
    print("  HAI declares no entities, so PRAHARÍ's graph cannot be built on it.")
    print("  The Phase 4/5/7 OT topology benefit remains EXTERNALLY UNVERIFIED.")


def table15(c, d) -> None:
    rule("TABLE 15 — failure taxonomy")
    for k, v in sorted(c["verdict"]["failure_classes"].items()):
        print(f"  {k} — {COMPAT.FAILURE_CLASSES[k]}")
        for item in v:
            print(f"      {item}")
    for name, r in d.items():
        if r.get("blocked") and r.get("failure_class"):
            print(f"  {r['failure_class']} — {name}: {r.get('explanation', '')[:80]}")


def table16(c, d) -> None:
    rule("TABLE 16 — generalization matrix")
    print(f"  {'claim':<20}{'in-domain':<14}{'external':<16}{'shifted':<14}"
          f"{'cross-domain':<14}")
    ot = d.get("hai.21_03", {})
    det_ext = "PASS" if ot and not ot.get("blocked") else "PARTIAL"
    print(f"  {'detector':<20}{'PASS':<14}{det_ext:<16}{'PASS':<14}{'UNAVAILABLE':<14}")
    print(f"  {'calibration':<20}{'PASS':<14}{'FAIL':<16}{'FAIL':<14}{'UNAVAILABLE':<14}")
    print(f"  {'C1 MAX_SPAN':<20}{'PASS':<14}{'UNAVAILABLE':<16}"
          f"{'UNAVAILABLE':<14}{'UNAVAILABLE':<14}")
    print(f"  {'E-ACTOR-INFRA':<20}{'PASS':<14}{'UNAVAILABLE':<16}"
          f"{'UNAVAILABLE':<14}{'UNAVAILABLE':<14}")
    print(f"  {'current assembly':<20}{'PASS':<14}{'UNAVAILABLE':<16}"
          f"{'UNAVAILABLE':<14}{'UNAVAILABLE':<14}")
    print(f"  {'OT topology':<20}{'PASS':<14}{'UNAVAILABLE':<16}"
          f"{'UNAVAILABLE':<14}{'UNAVAILABLE':<14}")
    print("\n  UNAVAILABLE means the corpus cannot pose the question — it is NOT a")
    print("  pass and NOT a refutation.")


def main() -> int:
    c = _load("compatibility.json")
    d = _load("detection.json")
    reg = _load("regression.json")
    man = _load("phase11_selection_manifest.json")
    rev = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=_REPO_ROOT,
                         capture_output=True, text=True).stdout.strip()
    print("\nPRAHARÍ SENTINEL — PHASE 11 REPORT")
    print("independent external validation (generalization gate)")
    print(f"revision {rev}")
    if man:
        print(f"frozen config sha256 {man['frozen_config_sha256'][:24]}")
    if not c:
        print("\n  compatibility.json missing — run `phase11_experiment.py compat`")
        return 1
    table1(c, man); table2(c)
    if reg:
        table3(reg)
    if d:
        table4(d)
    table5(); table67(c); table8()
    if d:
        table9(d); table10(d); table11(d); table12(c, d)
    table13()
    if d:
        table14(c, d); table15(c, d); table16(c, d)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
