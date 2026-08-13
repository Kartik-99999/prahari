#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 14 — TABLES 1-16."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.research.external_incident import gate as G  # noqa: E402

OUT = _REPO_ROOT / "experiments" / "phase14"
ARMS = ("A_current", "B_c1", "C_c1_actor_infra")


def _load(n):
    p = OUT / n
    return json.loads(p.read_text()) if p.exists() else None


def rule(t):
    print(f"\n{t}\n{'=' * len(t)}")


def t1(inv):
    rule("TABLE 1 — candidate dataset inventory")
    print("  A DOCUMENTED_NOT_ACQUIRED entry is a research LEAD, not evidence.")
    print(f"  {'dataset':<30}{'verification':<26}{'capability status':<40}")
    for k, a in inv["assessments"].items():
        c = a["candidate"]
        print(f"  {k:<30}{c['verification']:<26}{c['capability_status']:<40}")


def t2(inv):
    rule("TABLE 2 — independence / provenance")
    print(f"  {'dataset':<30}{'generator':<34}{'independent':>12}  reason")
    for k, a in inv["assessments"].items():
        c, i = a["candidate"], a["independence"]
        print(f"  {k:<30}{(c['generator'] or '—')[:33]:<34}"
              f"{str(i.get('independent')):>12}  {i['reason'][:52]}")


def t3(inv):
    rule("TABLE 3 — capability matrix (two tracks, gated separately)")
    print(f"  {'dataset':<30}{'TRACK1 C1':<30}{'TRACK2 E-ACTOR-INFRA':<30}")
    for k, a in inv["assessments"].items():
        print(f"  {k:<30}{a['track1_c1']['status']:<30}"
              f"{a['track2_actor_infra']['status']:<30}")
    print("\n  blocking fields:")
    for k, a in inv["assessments"].items():
        if a["track1_c1"]["missing"]:
            print(f"    {k:<30}{a['track1_c1']['missing']}")


def t4(inv):
    rule("TABLE 4 — licensing")
    print(f"  {'dataset':<30}{'licence':<20}{'acquisition':<44}")
    for k, a in inv["assessments"].items():
        c = a["candidate"]
        print(f"  {k:<30}{c['licence']:<20}{c['acquisition'][:43]:<44}")


def _fam(pops, fam):
    return {k: v for k, v in pops["populations"].items()
            if v["population"]["population"] == fam}


def t5(pops):
    rule("TABLE 5 — C1 long-campaign analysis (TIER 0 CONTROLLED)")
    print("  MAX_SPAN is frozen at 30 days and is NOT swept; the corpus is.")
    print(f"  {'days':>6}{'arm':<22}{'incidents':>11}{'ideal':>7}{'recall':>8}"
          f"{'fragmentation':>15}")
    for sid, e in _fam(pops, "A_duration").items():
        for a in ARMS:
            v = e["arms"][a]
            print(f"  {e['population']['value']:>6}{a:<22}{v['incidents']:>11}"
                  f"{e['population']['ideal_incidents']:>7}"
                  f"{v['campaign_recall']:>8.3f}{v['false_separation']:>15}")


def t6(pops):
    rule("TABLE 6 — multi-actor campaign analysis (TIER 0 CONTROLLED)")
    print("  ONE campaign, ONE shared host, N compromised accounts. Ideal = 1 incident.")
    print(f"  {'actors':>7}{'arm':<22}{'incidents':>11}{'recall':>8}"
          f"{'false separations':>19}")
    for sid, e in _fam(pops, "B_multi_actor").items():
        for a in ARMS:
            v = e["arms"][a]
            print(f"  {e['population']['value']:>7}{a:<22}{v['incidents']:>11}"
                  f"{v['campaign_recall']:>8.3f}{v['false_separation']:>19}")


def t7(pops):
    rule("TABLE 7 — shared-infrastructure analysis (TIER 0 CONTROLLED)")
    print("  M separate campaigns, disjoint actors, ONE shared host. Ideal = M.")
    print(f"  {'campaigns':>10}{'arm':<22}{'incidents':>11}{'mixed':>7}"
          f"{'contamination':>15}{'recall':>8}")
    for sid, e in _fam(pops, "C_shared_infra").items():
        for a in ARMS:
            v = e["arms"][a]
            print(f"  {e['population']['value']:>10}{a:<22}{v['incidents']:>11}"
                  f"{v['mixed_incidents']:>7}{v['contamination']:>15}"
                  f"{v['campaign_recall']:>8.3f}")
    print("\n  ADJACENCY — families B and C at equal actor count:")
    for n, v in pops["adjacency"].items():
        print(f"    n={n}: identical actor/host structure = "
              f"{v['same_actor_host_structure']}")
    print(f"    {list(pops['adjacency'].values())[0]['note']}")


def t8to13(pops):
    rule("TABLES 8-13 — incident metrics, recall, fragmentation, "
         "contamination, purity, workload")
    print("  Aggregated over all TIER 0 population members.")
    agg = {a: {"inc": 0, "recall": [], "mixed": 0, "contam": 0, "false_sep": 0}
           for a in ARMS}
    for e in pops["populations"].values():
        for a in ARMS:
            v = e["arms"][a]
            agg[a]["inc"] += v["incidents"]
            agg[a]["recall"].append(v["campaign_recall"])
            agg[a]["mixed"] += v["mixed_incidents"]
            agg[a]["contam"] += v["contamination"]
            agg[a]["false_sep"] += v["false_separation"]
    print(f"  {'arm':<22}{'incidents':>11}{'mean recall':>13}{'mixed':>7}"
          f"{'contamination':>15}{'false separations':>19}")
    for a in ARMS:
        v = agg[a]
        print(f"  {a:<22}{v['inc']:>11}"
              f"{sum(v['recall']) / len(v['recall']):>13.4f}{v['mixed']:>7}"
              f"{v['contam']:>15}{v['false_sep']:>19}")
    print("\n  No single utility score is constructed; the tradeoff is preserved.")


def t14(inv):
    rule("TABLE 14 — failure taxonomy")
    for k, v in G.FAILURE_CLASSES.items():
        print(f"  {k}: {v}")
    print(f"\n  {'dataset':<30}classes")
    for k, a in inv["assessments"].items():
        print(f"  {k:<30}{G.classify(a)}")


def t15(inv):
    rule("TABLE 15 — independent OT status")
    hai = inv["assessments"].get("hai.21_03")
    print("  hai.21_03 is a genuine independent OT HIL capture.")
    print(f"    TRACK1 (C1)          : {hai['track1_c1']['status']}")
    print(f"    missing              : {hai['track1_c1']['missing']}")
    print(f"    TRACK2 (E-ACTOR-INFRA): {hai['track2_actor_infra']['status']}")
    print("\n  Phase 11 DETECTOR evidence on this capture stands and is SEPARATE:")
    print("    ROC-AUC 0.871 · PR-AUC 0.346 · baseline PR 0.020 · recall 0.653")
    print("  INDEPENDENT_OT_ASSEMBLY_VALIDATION remains an OPEN REQUIREMENT.")


def t16(inv, pops):
    rule("TABLE 16 — updated claim matrix")
    print("  UNAVAILABLE is never converted to FAIL; BLOCKED is never converted to PASS.")
    rows = [
        ("Detector generalization", "SUPPORTED", "unchanged (Phase 11)"),
        ("Calibration transfer", "REFUTED", "unchanged (Phase 11)"),
        ("C1 generalization", "UNVERIFIED",
         "no independent corpus; TIER 0 evidence cannot change this"),
        ("E-ACTOR-INFRA generalization", "UNVERIFIED", "same"),
        ("E-ACTOR-INFRA multi-actor safety", "REFUTED (TIER 0 CONTROLLED)",
         "false-separates every N>=2 actor campaign"),
        ("E-ACTOR-INFRA shared-infra benefit", "SUPPORTED (TIER 0 CONTROLLED)",
         "separates M campaigns for every M tested"),
        ("OT topology generalization", "UNVERIFIED", "unchanged"),
        ("Fusion / Temporal DL / GNN", "REFUTED", "unchanged"),
        ("Incident assembly generalization", "BLOCKED",
         inv["verdict"]["independent_incident_validation"]),
        ("Baseline-v2", "NOT_JUSTIFIED", "unchanged"),
    ]
    print(f"  {'claim':<40}{'status':<32}note")
    for c, s, n in rows:
        print(f"  {c:<40}{s:<32}{n[:44]}")


def main() -> int:
    inv, pops = _load("inventory.json"), _load("populations.json")
    reg = _load("regression.json")
    rev = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=_REPO_ROOT,
                         capture_output=True, text=True).stdout.strip()
    print("\nPRAHARÍ SENTINEL — PHASE 14 REPORT")
    print("independent incident-response validation")
    print(f"revision {rev}")
    if pops:
        print(f"population claim level: {pops['claim_level']}")
    if not inv:
        print("\n  inventory.json missing — run `phase14_experiment.py inventory`")
        return 1
    t1(inv); t2(inv); t3(inv); t4(inv)
    if pops:
        t5(pops); t6(pops); t7(pops); t8to13(pops)
    t14(inv); t15(inv); t16(inv, pops)
    if reg:
        rule("PHASE 13 REGRESSION")
        print(f"  scenarios re-run: {reg['scenarios']}  "
              f"signature mismatches: {len(reg['mismatches'])}")
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
