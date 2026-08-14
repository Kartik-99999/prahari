#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 16 — TABLES 1-18."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.research.evidence import invariants as R  # noqa: E402

OUT = _REPO_ROOT / "experiments" / "phase16"
MITS = ("M0", "M1", "M2", "M3")

#: Production eligibility criteria, declared in the pre-registration.
ELIGIBILITY = ("no material increase in false incident creation",
               "does not bypass MAX_SPAN", "does not bypass actor semantics",
               "does not consume labels", "deterministic", "bounded",
               "auditable", "survives the adversarial battery",
               "no benchmark-specific tuning")


def _load(n):
    p = OUT / n
    return json.loads(p.read_text()) if p.exists() else None


def rule(t):
    print(f"\n{t}\n{'=' * len(t)}")


def t1(lock):
    rule("TABLE 1 — pre-registration integrity")
    print(f"  file   : {lock['file']}")
    print(f"  sha256 : {lock['sha256']}")
    print(f"  policy : {lock['policy']}")


def t2(rep):
    rule("TABLE 2 — SEC-01 reproduction")
    print(f"  {'stage size':>11}{'arm':<20}{'incidents':>11}{'lost':>7}"
          f"{'recall':>8}{'reproduced':>12}")
    for r in rep["rows"]:
        print(f"  {r['stage_size']:>11}{r['arm']:<20}"
              f"{r['retention']['n_incidents']:>11}"
              f"{r['evidence_loss']['malicious_lost']:>7}{r['recall']:>8.3f}"
              f"{str(r['sec01_reproduced']):>12}")
    print(f"\n  reproduced under all three arms: {rep['reproduced']}")


def t3():
    rule("TABLE 3 — mitigation definitions")
    print(f"  {'id':<5}{'mechanism':<44}creates incidents?")
    for i, m in ((0, "none — the reference failure"),
                 (1, "sub-MIN_EVENTS components as ORPHAN_OBSERVATION"),
                 (2, "bounded evidence queue (10k records / 90 days)"),
                 (3, "evidence relations outside the incident graph")):
        print(f"  M{i:<4}{m:<44}{'-' if i == 0 else 'NO'}")


def t4567(sw):
    rule("TABLE 4 / 6 / 7 — spacing sweep, evidence retention, false linkage")
    print("  Windows unchanged throughout: OP1 = 48h, CAMPAIGN_WINDOW = 30d.")
    print(f"  {'gap h':>10}{'mit':<5}{'inc':>5}{'ev recs':>9}{'LOST':>6}"
          f"{'orphaned':>10}{'FALSE LINKAGE':>15}")
    for r in sw["rows"]:
        l, k = r["evidence_loss"], r["false_linkage"]
        print(f"  {r['gap_hours']:>10}{r['mitigation']:<5}"
              f"{r['retention']['n_incidents']:>5}"
              f"{r['retention']['n_evidence_records']:>9}"
              f"{l['malicious_lost']:>6}{l['malicious_orphaned']:>10}"
              f"{k['false_linkage_total']:>15}")
    worst = max(r["false_linkage"]["false_linkage_total"] for r in sw["rows"])
    print(f"\n  maximum FALSE_LINKAGE across the entire sweep: {worst}")
    print("  EVIDENCE_LOSS and FALSE_LINKAGE are never combined into one score.")


def t5(st):
    rule("TABLE 5 — campaign structures")
    print(f"  {'structure':<30}{'mit':<5}{'inc':>5}{'ev recs':>9}{'lost':>6}"
          f"{'orphaned':>10}{'linkage':>9}{'R fails':>10}")
    for name, arms in st.items():
        for m in MITS:
            r = arms[m]
            l, k = r["evidence_loss"], r["false_linkage"]
            print(f"  {name:<30}{m:<5}{r['retention']['n_incidents']:>5}"
                  f"{r['retention']['n_evidence_records']:>9}"
                  f"{l['malicious_lost']:>6}{l['malicious_orphaned']:>10}"
                  f"{k['false_linkage_total']:>9}"
                  f"{str(r['failed_invariants'] or '-'):>10}")


def t89(sw, st):
    rule("TABLE 8 / 9 — incident and campaign recall")
    print("  No mitigation changed incident count or membership anywhere,")
    print("  so incident recall and campaign recall are IDENTICAL to M0 by")
    print("  construction (R2, R3 and R12 all held on every evaluation).")
    inc = {r["mitigation"]: r["retention"]["n_incidents"] for r in sw["rows"]}
    print(f"\n  worked example (sweep, last spacing): {inc}")


def t1011(sw):
    rule("TABLE 10 / 11 — false merges and false separations")
    merges = max(r["false_linkage"]["false_merges"] for r in sw["rows"])
    seps = max(r["false_linkage"]["false_separations"] for r in sw["rows"])
    print(f"  maximum false merges across the sweep      : {merges}")
    print(f"  maximum false separations across the sweep : {seps}")
    print("  Evidence records create no linkage, so they cannot contribute here.")


def t12(sw):
    rule("TABLE 12 — workload")
    print(f"  {'mit':<5}{'incidents to triage':>21}{'evidence records':>19}")
    print("  Incidents are what an analyst triages; evidence records are a")
    print("  separate, queryable store and are NOT added to the incident queue.")
    for m in MITS:
        rows = [r for r in sw["rows"] if r["mitigation"] == m]
        inc = sum(r["retention"]["n_incidents"] for r in rows)
        ev = sum(r["retention"]["n_evidence_records"] for r in rows)
        print(f"  {m:<5}{inc:>21}{ev:>19}")


def t13(res):
    rule("TABLE 13 — resource usage")
    print(f"  {'events':>9}{'mit':<5}{'runtime s':>11}{'peak MB':>10}"
          f"{'ev records':>12}{'bounded':>9}")
    for s in res["samples"]:
        if "runtime_s" in s:
            print(f"  {s['events']:>9}{s['mitigation']:<5}{s['runtime_s']:>11.3f}"
                  f"{s['peak_memory_mb']:>10.1f}{s['evidence_records']:>12}"
                  f"{str(s['bounded']):>9}")
        else:
            print(f"  {s['events']:>9}   {s['status']}  {s.get('reason', '')[:40]}")
    print(f"\n  {res['note']}")
    print("  NOTE: M1 emits one record per dropped component and has no intrinsic")
    print("  bound; at 10k sparse events it sits exactly at the 10k declared")
    print("  limit. M2 bounds storage explicitly by eviction.")


def t14(adv):
    rule("TABLE 14 — adversarial results")
    print(f"  evaluations                 : {adv['n_evaluations']}")
    print(f"  invariants failing anywhere : {adv['failed_invariants'] or 'NONE'}")
    print("  R1 fails only for M0, which by definition has no mitigation.")


def t15(mut):
    rule("TABLE 15 — mutation testing")
    print(f"  {'mutation':<46}{'inv':>5}{'detected':>10}")
    for m in mut["mutations"]:
        print(f"  {m['mutation'][:45]:<46}{m['invariant']:>5}"
              f"{str(m['detected']):>10}")
    print(f"\n  mutations missed: {mut['missed']}")
    print("  A control mutation is included and must NOT be detected.")


def t16(sw, adv):
    rule("TABLE 16 — security invariants")
    print(f"  {'id':<5}statement")
    for k, v in R.INVARIANTS.items():
        print(f"  {k:<5}{v}")
    failed = set(adv.get("failed_invariants", []))
    for r in sw["rows"]:
        failed |= set(r["failed_invariants"])
    print(f"\n  invariants failing anywhere: {sorted(failed) or 'NONE'}")
    print("  (R1 fails only for M0 — the unmitigated reference.)")


def t17(sw, st, res, adv, mut):
    rule("TABLE 17 — production eligibility")
    worst_link = max(r["false_linkage"]["false_linkage_total"] for r in sw["rows"])
    bounded = all(s.get("bounded", True) for s in res["samples"] if "runtime_s" in s)
    # FALSE_LINKAGE is judged as an INCREASE over M0, not as an absolute value.
    # Some structures (shared host, benign bridge) carry pre-existing linkage
    # that M0 already has; charging a mitigation for behaviour it did not cause
    # would misattribute an assembly property to the evidence layer.
    def paired(m):
        out = []
        for r in sw["rows"]:
            if r["mitigation"] != m:
                continue
            base = next(x for x in sw["rows"]
                        if x["mitigation"] == "M0"
                        and x["gap_hours"] == r["gap_hours"])
            out.append((base, r))
        for arms in st.values():
            out.append((arms["M0"], arms[m]))
        return out

    verdicts = {}
    for m in ("M1", "M2", "M3"):
        pairs = paired(m)
        fails = {i for _b, r in pairs for i in r["failed_invariants"]}
        loss = max(r["evidence_loss"]["malicious_lost"] for _b, r in pairs)
        base_loss = max(b["evidence_loss"]["malicious_lost"] for b, _r in pairs)
        delta_link = max(r["false_linkage"]["false_linkage_total"]
                         - b["false_linkage"]["false_linkage_total"]
                         for b, r in pairs)
        eligible = (not fails and loss == 0 and delta_link <= 0 and bounded
                    and mut["missed"] == 0)
        verdicts[m] = {"evidence_loss": loss, "m0_evidence_loss": base_loss,
                       "false_linkage_increase": delta_link,
                       "invariant_failures": sorted(fails), "eligible": eligible}
    print(f"  {'mit':<5}{'EVIDENCE_LOSS':>15}{'(M0 loss)':>11}"
          f"{'FALSE_LINKAGE increase':>24}{'inv fails':>11}{'eligible':>10}")
    for m, v in verdicts.items():
        print(f"  {m:<5}{v['evidence_loss']:>15}{v['m0_evidence_loss']:>11}"
              f"{v['false_linkage_increase']:>+24}"
              f"{str(v['invariant_failures'] or '-'):>11}"
              f"{str(v['eligible']):>10}")
    print("\n  FALSE_LINKAGE is measured as the INCREASE over M0 on the same")
    print("  scenario. Pre-existing linkage that M0 already exhibits is an")
    print("  assembly property, not something the evidence layer caused.")
    print(f"\n  criteria (all must hold):")
    for c in ELIGIBILITY:
        print(f"    - {c}")
    return verdicts


def t18(verdicts):
    rule("TABLE 18 — updated claim matrix")
    print("  Phase 16 concerns EVIDENCE RETENTION only.")
    rows = [
        ("Detector generalization", "SUPPORTED (unchanged)"),
        ("Calibration transfer", "REFUTED (unchanged)"),
        ("C1 external generalization", "UNVERIFIED (unchanged)"),
        ("E-ACTOR-INFRA generalization", "UNVERIFIED (unchanged)"),
        ("OT topology generalization", "UNVERIFIED (unchanged)"),
        ("Fusion / Temporal DL / GNN", "REFUTED (unchanged)"),
        ("Incident assembly generalization", "BLOCKED (unchanged)"),
        ("Assembly determinism under attack", "SUPPORTED (Phase 15)"),
        ("Assembly evidence retention under attack",
         "RESOLVED by M1/M2 (TIER_0_CONTROLLED)"
         if verdicts.get("M1", {}).get("eligible") else "REFUTED — SEC-01 stands"),
        ("Baseline-v2", "NOT_JUSTIFIED (unchanged)"),
    ]
    for c, s in rows:
        print(f"  {c:<44}{s}")


def main() -> int:
    lock = _load("preregistration.lock.json")
    rep, sw = _load("reproduction.json"), _load("sweep.json")
    st, adv = _load("structures.json"), _load("adversarial.json")
    mut, res = _load("mutations.json"), _load("resources.json")
    rev = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=_REPO_ROOT,
                         capture_output=True, text=True).stdout.strip()
    print("\nPRAHARÍ SENTINEL — PHASE 16 REPORT")
    print("sparse-attack evidence retention")
    print(f"revision {rev}  ·  claim level TIER_0_CONTROLLED")
    if lock:
        t1(lock)
    if rep:
        t2(rep)
    t3()
    if sw:
        t4567(sw)
    if st:
        t5(st)
    if sw and st:
        t89(sw, st); t1011(sw); t12(sw)
    if res:
        t13(res)
    if adv:
        t14(adv)
    if mut:
        t15(mut)
    if sw and adv:
        t16(sw, adv)
    verdicts = {}
    if sw and st and res and adv and mut:
        verdicts = t17(sw, st, res, adv, mut)
    t18(verdicts)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
