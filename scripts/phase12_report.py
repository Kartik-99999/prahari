#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 12 — TABLES 1-12 and the final claim matrix."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.research.corpus.capabilities import BLOCKER_CLASSES, CAPABILITIES  # noqa: E402
from packages.research.corpus.provenance import (  # noqa: E402
    SOURCE_MAX_CONFIDENCE,
    TIER_CLAIMS,
)
from packages.research.corpus.schema import (  # noqa: E402
    FIELD_CONTRACT,
    PLACEHOLDER_ACTORS,
    ActorStatus,
    EntityType,
    INFRASTRUCTURE_TYPES,
)

OUT = _REPO_ROOT / "experiments" / "phase12"


def _load(n):
    p = OUT / n
    return json.loads(p.read_text()) if p.exists() else None


def rule(t):
    print(f"\n{t}\n{'=' * len(t)}")


def table1() -> None:
    rule("TABLE 1 — incident-response event schema")
    print(f"  {'field':<16}{'type':<18}{'nullable policy':<20}{'provenance':<14}semantics")
    for name, typ, null, prov, sem in FIELD_CONTRACT:
        print(f"  {name:<16}{typ:<18}{null:<20}{prov:<14}{sem[:52]}")


def table2(inv) -> None:
    rule("TABLE 2 — existing dataset capability matrix")
    ds = inv["capability_matrices"]
    head = ["timestamps", "entities", "actors", "campaign_labels",
            "incident_labels", "multi_campaign", "independent_provenance"]
    print(f"  {'dataset':<26}" + "".join(f"{h[:11]:>13}" for h in head))
    for name, m in ds.items():
        print(f"  {name:<26}" +
              "".join(f"{m['flags'][h][:11]:>13}" for h in head))
    print(f"\n  full capability list ({len(CAPABILITIES)}): {list(CAPABILITIES)}")
    print("\n  claim support (True = every required capability AVAILABLE):")
    print(f"  {'dataset':<26}{'detector':>10}{'c1':>6}{'e-actor':>9}"
          f"{'campaign sep':>14}{'incident q':>12}{'external':>10}")
    for name, m in ds.items():
        c = m["claims"]
        print(f"  {name:<26}{str(c['detector_evaluation']['supported']):>10}"
              f"{str(c['c1_max_span']['supported']):>6}"
              f"{str(c['e_actor_infra']['supported']):>9}"
              f"{str(c['campaign_separation']['supported']):>14}"
              f"{str(c['incident_quality']['supported']):>12}"
              f"{str(c['external_validation']['supported']):>10}")


def table34(inv) -> None:
    rule("TABLE 3 — dataset tier classification")
    print(f"  {'dataset':<26}{'tier':<30}may support")
    for name, f in inv["dataset_facts"].items():
        tier = f["tier"]
        claim = next(v for k, v in TIER_CLAIMS.items() if k.value == tier)
        print(f"  {name:<26}{tier:<30}{claim[:56]}")

    rule("TABLE 4 — dataset provenance")
    print(f"  {'dataset':<26}{'source':<46}acquisition")
    for name, f in inv["dataset_facts"].items():
        print(f"  {name:<26}{f['source'][:45]:<46}{f['acquisition'][:40]}")


def table5(inv) -> None:
    rule("TABLE 5 — licensing status")
    print(f"  {'dataset':<26}{'licence':<24}{'redistribution':<18}usable")
    for name, f in inv["dataset_facts"].items():
        m = inv["capability_matrices"][name]
        print(f"  {name:<26}{f['licence']:<24}"
              f"{m['flags']['redistribution']:<18}"
              f"{f['licence'] not in ('UNKNOWN', 'BLOCKED')}")


def table6(inv) -> None:
    rule("TABLE 6 — external validation blockers")
    print(f"  classes: {BLOCKER_CLASSES}")
    by = {}
    for b in inv["blockers"]:
        by.setdefault(b["blocker_id"].split(":")[0], []).append(b)
    print(f"\n  {'id':<5}{'datasets':>10}  missing capability / why it matters")
    for k in sorted(by):
        rows = by[k]
        print(f"  {k:<5}{len(rows):>10}  {rows[0]['missing_capability']}")
        print(f"  {'':<15}  why: {rows[0]['why_it_matters'][:88]}")
        print(f"  {'':<15}  fix: {rows[0]['possible_resolution'][:88]}")
    print(f"\n  total OPEN blockers: {len(inv['blockers'])}")


def table78() -> None:
    rule("TABLE 7 — actor taxonomy")
    print(f"  {'status':<14}meaning")
    print(f"  {ActorStatus.KNOWN.value:<14}present, non-empty, not a placeholder "
          f"-> actor_value set")
    print(f"  {ActorStatus.MISSING.value:<14}absent / None / NaN -> actor_value None")
    print(f"  {ActorStatus.UNKNOWN.value:<14}a declared placeholder -> actor_value None")
    print(f"  {ActorStatus.CONFLICTING.value:<14}>=2 distinct KNOWN actors where one "
          f"is expected")
    print(f"\n  placeholders rejected: {sorted(PLACEHOLDER_ACTORS)}")
    print("  INVARIANT: MISSING and UNKNOWN never satisfy 'distinct actor' (fail-open)")

    rule("TABLE 8 — entity taxonomy")
    print(f"  {'type':<12}{'role':<18}")
    for t in EntityType:
        role = "INFRASTRUCTURE" if t in INFRASTRUCTURE_TYPES else (
            "PRINCIPAL" if t is EntityType.USER else "other")
        print(f"  {t.value:<12}{role:<18}")
    print("\n  An actor is a PRINCIPAL. A host/IP/device is infrastructure.")
    print("  E-ACTOR-INFRA depends on that distinction being real.")


def table9() -> None:
    rule("TABLE 9 — campaign annotation taxonomy")
    print(f"  {'source':<28}{'max confidence':<16}")
    for src, conf in SOURCE_MAX_CONFIDENCE.items():
        print(f"  {src.value:<28}{conf.value:<16}")
    print("\n  A DERIVED label can never be GOLD. Confidence levels are never")
    print("  silently mixed: GroundTruth.assert_single_confidence() raises.")


def table10(val) -> None:
    rule("TABLE 10 — synthetic scenario inventory (TIER 0)")
    if not val:
        print("  corpus_validation.json missing")
        return
    print(f"  {'scenario':<34}{'events':>7}{'mal':>5}{'camp':>6}{'span d':>9}"
          f"  tests")
    for sid, r in sorted(val["scenarios"].items()):
        print(f"  {sid:<34}{r['events']['n_events']:>7}"
              f"{r['ground_truth']['n_malicious']:>5}"
              f"{r['ground_truth']['n_campaigns']:>6}"
              f"{r['events']['span_days']:>9.2f}  {r['spec']['tests'][:44]}")
    print(f"\n  scenarios: {val['n_scenarios']}  contract violations: "
          f"{len(val['contract_violations'])}")
    print(f"  {val['honesty_note']}")


def table11(val) -> None:
    rule("TABLE 11 — Phase 13 pre-registration")
    lock = _load("preregistration.lock.json")
    if not lock:
        print("  not locked")
        return
    print(f"  file   : {lock['file']}")
    print(f"  sha256 : {lock['sha256']}")
    print(f"  policy : {lock['policy']}")
    prereg = _REPO_ROOT / "experiments" / "phase13_preregistration.yaml"
    text = prereg.read_text()
    print(f"\n  hypotheses declared: "
          f"{[ln.split('id: ')[1].strip() for ln in text.splitlines() if '  - id: H' in ln]}")
    print(f"  arms declared      : "
          f"{[ln.split('name: ')[1].strip() for ln in text.splitlines() if '    name: ' in ln]}")


def table12(inv, val) -> None:
    rule("TABLE 12 — open validation claims / CLAIM MATRIX")
    print("  UNVERIFIED is not a failure. BLOCKED is not a success.")
    print(f"\n  {'claim':<34}{'status':<22}{'supported by':<26}not supported by")
    rows = [
        ("Detector generalization", "SUPPORTED",
         "hai.21_03 (TIER 1), CIC DDoS", "no TIER 3 operational data"),
        ("Calibration transfer", "REFUTED",
         "Phase 11: FPR 0.45x-1.33x", "—"),
        ("C1 generalization", "UNVERIFIED",
         "in-domain only (Phase 8)", "no external corpus with timestamps+entities"),
        ("E-ACTOR-INFRA generalization", "UNVERIFIED",
         "in-domain only (Phase 9-10)", "no corpus with an actor field"),
        ("OT topology generalization", "UNVERIFIED",
         "PRAHARÍ ot scenario (TIER 0)", "hai.21_03 has no entities"),
        ("Fusion benefit", "REFUTED",
         "Phases 5-7: zero weak signals recovered", "—"),
        ("Temporal DL benefit", "REFUTED", "Phase 2", "—"),
        ("GNN benefit", "REFUTED", "Phases 3-4", "—"),
        ("Incident assembly generalization", "BLOCKED",
         "—", "PUBLIC_INCIDENT_CORPUS_UNAVAILABLE (19 open blockers)"),
        ("Baseline-v2", "NOT_JUSTIFIED",
         "—", "requires incident-level external validation"),
    ]
    for claim, status, sup, unsup in rows:
        print(f"  {claim:<34}{status:<22}{sup[:25]:<26}{unsup[:40]}")
    print(f"\n  PUBLIC INCIDENT CORPUS : {inv['verdict']['public_incident_corpus']}")
    print(f"  INDEPENDENT OT ASSEMBLY: "
          f"{inv['verdict']['independent_ot_assembly_validation']}")
    print(f"  BASELINE-V2            : {inv['verdict']['baseline_v2']}")


def main() -> int:
    inv, val = _load("inventory.json"), _load("corpus_validation.json")
    rev = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=_REPO_ROOT,
                         capture_output=True, text=True).stdout.strip()
    print("\nPRAHARÍ SENTINEL — PHASE 12 REPORT")
    print("incident-response corpus foundation (evaluation infrastructure)")
    print(f"revision {rev}")
    table1()
    if inv:
        table2(inv); table34(inv); table5(inv); table6(inv)
    table78(); table9()
    table10(val); table11(val)
    if inv:
        table12(inv, val)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
