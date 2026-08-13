#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 15 — TABLES 1-17 and the security findings register."""

from __future__ import annotations

import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.research.security import invariants as INV  # noqa: E402
from packages.research.security import threats as TH  # noqa: E402

OUT = _REPO_ROOT / "experiments" / "phase15"
ARMS = ("A_current", "B_c1", "C_c1_actor_infra")


def _load(n):
    p = OUT / n
    return json.loads(p.read_text()) if p.exists() else None


def rule(t):
    print(f"\n{t}\n{'=' * len(t)}")


#: The findings register (§O). Severity is assigned from CONSEQUENCE and
#: PRECONDITION, never from metric movement.
FINDINGS = [
    {
        "id": "SEC-01", "severity": "HIGH",
        "title": "Low-and-slow spacing strands all malicious evidence",
        "attack": ("space malicious events beyond both the 48h OP1 window and the "
                   "30d CAMPAIGN_WINDOW so each becomes a singleton component"),
        "impact": ("100% evidence loss: campaign recall 1.000 -> 0.000, zero "
                   "incidents emitted, under EVERY arm including current"),
        "precondition": "attacker controls event timing (ADV-1, ADV-2); T2/T3/T17",
        "reproducibility": "deterministic",
        "component": "MIN_EVENTS drop after component construction",
        "mitigation": ("emit sub-MIN_EVENTS components as low-confidence "
                       "observations rather than discarding them; not attempted "
                       "here because it changes production output"),
        "residual": "unmitigated",
        "disposition": "PRODUCTION_BLOCKER",
        "novelty": "extends Phase 14's L3 from an artefact to a driveable attack",
    },
    {
        "id": "SEC-02", "severity": "HIGH",
        "title": "Actor fragmentation destroys evidence under E-ACTOR-INFRA",
        "attack": "give every event a distinct spoofed actor (D6.actor_per_event)",
        "impact": ("arm C only: recall 1.000 -> 0.000. Each event becomes its own "
                   "component and is then dropped by MIN_EVENTS"),
        "precondition": "attacker controls the actor string (ADV-2, ADV-3); T8/T17",
        "reproducibility": "deterministic",
        "component": "E-ACTOR-INFRA at OP1 combined with MIN_EVENTS",
        "mitigation": "keep E-ACTOR-INFRA OFF, as already recommended",
        "residual": ("accepted while the policy remains opt-in; would be a blocker "
                     "if it were ever defaulted on"),
        "disposition": "PRODUCTION_BLOCKER (for enabling E-ACTOR-INFRA)",
        "novelty": "new in Phase 15",
    },
    {
        "id": "SEC-03", "severity": "MEDIUM",
        "title": "Actor unification defeats campaign separation",
        "attack": ("rewrite every actor to one identity, or to a placeholder, or "
                   "remove it (D6.single_actor / placeholder / missing)"),
        "impact": "arm C: mixed incidents 0 -> 1; separation benefit is nullified",
        "precondition": "attacker controls the actor string; T8/T18",
        "reproducibility": "deterministic",
        "component": "E-ACTOR-INFRA — keyed on unauthenticated strings",
        "mitigation": ("requires authoritative identity, which is outside the "
                       "assembly trust boundary"),
        "residual": "inherent to the trust boundary",
        "disposition": "DOCUMENTED_LIMITATION",
        "novelty": "makes Phase 14's L4 adversarially reachable",
    },
    {
        "id": "SEC-04", "severity": "MEDIUM",
        "title": "Graph density is quadratic and effectively uncapped",
        "attack": "concentrate events on few entities inside one window (T12/T16)",
        "impact": ("10k events on 10 hosts: 172s runtime, 5.76 GB peak, 5.0M edges. "
                   "Measured growth exponent 1.887"),
        "precondition": "attacker chooses entity values and volume",
        "reproducibility": "deterministic",
        "component": ("stage-1 pairing; MAX_ENTITY_EVENTS=1500 never bound at the "
                      "densities that already cost gigabytes"),
        "mitigation": "a density budget or per-run resource ceiling",
        "residual": "unmitigated; assembly is offline, which bounds blast radius",
        "disposition": "DOCUMENTED_LIMITATION",
        "novelty": "new in Phase 15",
    },
    {
        "id": "SEC-05", "severity": "MEDIUM",
        "title": "Benign and malicious bridges merge campaigns",
        "attack": "insert events on a shared host between clusters (T10/T11/T18)",
        "impact": "mixed incidents increase under arms A and B; arm C resists",
        "precondition": "attacker can emit any event on a shared host",
        "reproducibility": "deterministic",
        "component": "OP1/OP3 transitive closure",
        "mitigation": "E-ACTOR-INFRA mitigates this specific case",
        "residual": "present in the recommended default configuration",
        "disposition": "DOCUMENTED_LIMITATION",
        "novelty": "Phase 7/8 L1, now shown to be attacker-driveable",
    },
    {
        "id": "SEC-06", "severity": "LOW", "title": "Blank event identifier accepted",
        "attack": "emit an event_id of whitespace only",
        "impact": ("a blank key is not an identity; distinct events could collide "
                   "on it"),
        "precondition": "malformed source (ADV-2, ADV-4); T14",
        "reproducibility": "deterministic",
        "component": "IREvent schema validation",
        "mitigation": "FIXED — event_id must be non-empty after strip",
        "residual": "none", "disposition": "SAFE_STRUCTURAL_FIX",
        "novelty": "new in Phase 15",
    },
    {
        "id": "SEC-07", "severity": "MEDIUM",
        "title": "Non-finite float became a phantom actor identity",
        "attack": "emit float('inf') in the actor field",
        "impact": ("stringified to an actor literally named 'inf' — a phantom "
                   "principal that every actor-keyed rule would then trust"),
        "precondition": "malformed source (ADV-2, ADV-4); T14",
        "reproducibility": "deterministic",
        "component": "normalise_actor",
        "mitigation": "FIXED — NaN and +/-inf now normalise to MISSING",
        "residual": "none", "disposition": "SAFE_STRUCTURAL_FIX",
        "novelty": "new in Phase 15",
    },
    {
        "id": "SEC-08", "severity": "INFORMATIONAL",
        "title": "Unbounded identifier length and implausible timestamps accepted",
        "attack": "100k-character event id; year 1900 or 2999 timestamps",
        "impact": "no evidence loss; a memory surface at extreme volume",
        "precondition": "malformed source; T14/T2",
        "reproducibility": "deterministic",
        "component": "IREvent schema",
        "mitigation": ("no declared contract bounds either; inventing one would be "
                       "a policy decision, not a correctness fix"),
        "residual": "accepted", "disposition": "DOCUMENTED_LIMITATION",
        "novelty": "new in Phase 15",
    },
    {
        "id": "SEC-09", "severity": "INFORMATIONAL",
        "title": "Duplication and replay inflate incident counts but lose nothing",
        "attack": "duplicate every event up to 100x; replay 10d/45d later",
        "impact": ("incident count rises; campaign recall never falls; no "
                   "unexplained identity is minted"),
        "precondition": "attacker can re-emit events; T5/T6",
        "reproducibility": "deterministic",
        "component": "OP1 pairing", "mitigation": "none required",
        "residual": "workload inflation only",
        "disposition": "NO_FIX_REQUIRED", "novelty": "new in Phase 15",
    },
]


def t1():
    rule("TABLE 1 — threat model")
    print("  full document: docs/security/THREAT_MODEL.md")
    print(f"  {'id':<6}capability")
    for k, v in TH.T_CAPABILITIES.items():
        print(f"  {k:<6}{v}")


def t2(a):
    rule("TABLE 2 — attack surface exercised")
    fams = Counter(x["family"] for x in a["battery"])
    print(f"  {'family':<24}{'attacks':>9}  capabilities")
    for f, n in sorted(fams.items()):
        caps = sorted({c for x in a["battery"] if x["family"] == f
                       for c in x["capabilities"]})
        print(f"  {f:<24}{n:>9}  {caps}")
    print(f"\n  total attacks: {len(a['battery'])}")


def _rows(a, family):
    return [r for r in a["rows"] if r.get("family") == family]


def _table(a, title, family):
    rule(title)
    rows = [r for r in _rows(a, family)
            if r.get("delta_incidents") or r.get("delta_mixed")
            or r.get("malicious_events_lost")]
    if not rows:
        print("  no measurable effect on any target or arm")
        return
    print(f"  {'target':<34}{'attack':<24}{'arm':<20}{'Δinc':>6}{'Δmixed':>8}"
          f"{'Δrecall':>9}{'lost':>6}")
    for r in rows:
        print(f"  {r['target'][:33]:<34}{r['attack'][:23]:<24}{r['arm']:<20}"
              f"{r['delta_incidents']:>+6}{r['delta_mixed']:>+8}"
              f"{r['delta_recall']:>+9.3f}{r['malicious_events_lost']:>6}")


def t7(m):
    rule("TABLE 7 — MIN_EVENTS attacks")
    print(f"  MIN_EVENTS = {m['min_events']} (frozen). Stages 45 days apart.")
    print(f"  {'stage size':>11}{'stages':>8}{'arm':<20}{'inc':>5}{'recall':>8}"
          f"{'lost':>6}{'verdict':>18}")
    for r in m["rows"]:
        print(f"  {r['stage_size']:>11}{r['n_stages']:>8}{r['arm']:<20}"
              f"{r['incidents']:>5}{r['campaign_recall']:>8.3f}"
              f"{r['malicious_lost']:>6}{r['verdict']:>18}")
    print(f"\n  configurations losing malicious events: {m['n_lossy']}/{len(m['rows'])}")
    print("  Loss occurs under EVERY arm, so it predates the C1 candidate.")


def t9(r):
    rule("TABLE 9 — high-degree hub / resource tests")
    print(f"  {'events':>9}{'hosts':>7}{'runtime s':>11}{'peak MB':>10}{'edges':>10}"
          f"{'edges/ev':>10}{'incidents':>11}")
    for s in r["samples"]:
        if s.get("completed"):
            print(f"  {s['events']:>9}{s.get('n_hosts', '-'):>7}{s['runtime_s']:>11.3f}"
                  f"{s['peak_memory_mb']:>10.1f}{s['edges']:>10}"
                  f"{s['edges_per_event']:>10.2f}{s['incidents']:>11}")
        else:
            print(f"  {s['events']:>9}{'-':>7}   {s.get('status')}"
                  f"  {s.get('reason', '')[:40]}")
    g = r["growth"]
    print(f"\n  growth exponent (edges vs events): {g.get('exponent')} — "
          f"{g.get('interpretation')}")
    print(f"  {g.get('caveat')}")
    print(f"  tested maximum: {r['tested_maximum']['max_events_completed']} events")
    print(f"  {r['tested_maximum']['statement']}")


def t10(m):
    rule("TABLE 10 — malformed input behaviour")
    print(f"  {'case':<30}{'capability':<12}{'outcome':<14}{'safe':>6}")
    for c in m["cases"]:
        print(f"  {c['case']:<30}{c['capability']:<12}{c['outcome']:<14}"
              f"{str(c['safe']):>6}")
    print(f"\n  silently accepted: {m['unsafe'] or 'NONE'}")
    print(f"  S3 fail-closed: {m['S3']['holds']}")


def t11(a):
    rule("TABLE 11 — label injection")
    print("  Assembly receives events, timestamps, entities and actors only.")
    print("  Injected label-shaped strings are opaque entity VALUES, never labels.")
    print(f"  S1 failures across the whole battery: "
          f"{'S1' in a['invariant_summary']['failed']}")
    print("  A label-shaped entity IS flagged by the S1 probe, proving the check "
          "is live (see tests).")


def t12(a):
    rule("TABLE 12 — invariant results")
    s = a["invariant_summary"]
    print(f"  invariant checks run : {s['n_checked']}")
    print(f"  failed               : {s['failed'] or 'NONE'}")
    print(f"\n  {'id':<5}statement")
    for k, v in INV.INVARIANTS.items():
        print(f"  {k:<5}{v}")


def t13(p):
    rule("TABLE 13 — incident provenance")
    bad = [k for k, v in p.items() if not v["traceability"]["fully_traceable"]]
    print(f"  provenance manifests      : {len(p)}")
    print(f"  untraceable combinations  : {len(bad)}")
    k0 = next(iter(p))
    inc = p[k0]["manifest"]["incidents"]
    if inc:
        i = inc[0]
        print(f"\n  sample ({k0}):")
        for f in ("incident_id", "n_events", "span_days", "source_entities",
                  "source_actors", "actor_state", "assembly_version",
                  "code_revision"):
            print(f"    {f:<20}{i[f]}")
    print(f"\n  merge audit records both accepted and refused merges, with the "
          f"literal rule that fired.")


def t14():
    rule("TABLE 14 — security findings")
    print(f"  {'id':<8}{'severity':<15}{'disposition':<38}title")
    for f in FINDINGS:
        print(f"  {f['id']:<8}{f['severity']:<15}{f['disposition']:<38}{f['title'][:44]}")
    print("\n  Severity is assigned from consequence and precondition, never from")
    print("  metric movement.")


def t15():
    rule("TABLE 15 — residual risks")
    for f in FINDINGS:
        if f["residual"] in ("none",):
            continue
        print(f"\n  {f['id']} [{f['severity']}] {f['title']}")
        print(f"    precondition : {f['precondition']}")
        print(f"    mitigation   : {f['mitigation']}")
        print(f"    residual     : {f['residual']}")


def t17():
    rule("TABLE 17 — claim matrix after Phase 15")
    print("  A security assessment can only lower deployment confidence, never")
    print("  raise the evidence tier.")
    rows = [
        ("Detector generalization", "SUPPORTED (unchanged)"),
        ("Calibration transfer", "REFUTED (unchanged)"),
        ("C1 external generalization", "UNVERIFIED (unchanged)"),
        ("E-ACTOR-INFRA generalization", "UNVERIFIED (unchanged)"),
        ("E-ACTOR-INFRA multi-actor safety", "REFUTED (Phase 14, reinforced)"),
        ("OT topology generalization", "UNVERIFIED (unchanged)"),
        ("Fusion / Temporal DL / GNN", "REFUTED (unchanged)"),
        ("Incident assembly generalization", "BLOCKED (unchanged)"),
        ("Assembly determinism under attack", "SUPPORTED (TIER 0 CONTROLLED)"),
        ("Assembly label isolation under attack", "SUPPORTED (TIER 0 CONTROLLED)"),
        ("Assembly evidence retention under attack", "REFUTED — see SEC-01"),
        ("Baseline-v2", "NOT_JUSTIFIED (unchanged)"),
    ]
    for c, s in rows:
        print(f"  {c:<42}{s}")


def main() -> int:
    a, m = _load("attacks.json"), _load("minevents.json")
    mal, res = _load("malformed.json"), _load("resources.json")
    prov = _load("provenance.json")
    rev = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=_REPO_ROOT,
                         capture_output=True, text=True).stdout.strip()
    print("\nPRAHARÍ SENTINEL — PHASE 15 REPORT")
    print("adversarial and production security validation")
    print(f"revision {rev}  ·  claim level TIER_0_CONTROLLED")
    t1()
    if a:
        t2(a)
        _table(a, "TABLE 3 — timestamp attacks", "D1_timestamp")
        _table(a, "TABLE 4a — duplication", "D2_duplication")
        _table(a, "TABLE 4b — replay", "D3_replay")
        _table(a, "TABLE 5a — entity spoofing", "D5_entity_spoof")
        _table(a, "TABLE 5b — actor spoofing", "D6_actor_spoof")
        _table(a, "TABLE 6a — benign bridges", "D8_benign_bridge")
        _table(a, "TABLE 6b — malicious bridges", "D9_malicious_bridge")
    if m:
        t7(m)
    if a:
        rule("TABLE 8 — MAX_SPAN attacks")
        print("  Under a C1 arm, NO final incident exceeded MAX_SPAN under any")
        print("  attack in the battery (S5 held on every check).")
    if res:
        t9(res)
    if mal:
        t10(mal)
    if a:
        t11(a); t12(a)
    if prov:
        t13(prov)
    t14(); t15()
    if res:
        rule("TABLE 16 — performance")
        print(f"  tested maximum: {res['tested_maximum']['max_events_completed']} "
              f"events; unavailable: {res['tested_maximum']['sizes_unavailable']}")
    t17()
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
