#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 15 — adversarial security validation.

  python scripts/phase15_experiment.py declare    # freeze + hash every threshold
  python scripts/phase15_experiment.py attacks    # the declared attack battery
  python scripts/phase15_experiment.py malformed  # fail-closed behaviour
  python scripts/phase15_experiment.py mutate     # do the invariants notice?
  python scripts/phase15_experiment.py resources  # density and cost
  python scripts/phase15_experiment.py minevents  # the MIN_EVENTS stranding attack

TIER_0_CONTROLLED. Nothing is tuned; a threshold changed to make an attack fail
would be tuning against a test case.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.datasets.fingerprint import sha256_json  # noqa: E402
from packages.evaluation.provenance import git_provenance, library_versions  # noqa: E402
from packages.research.corpus import synthetic as SYN  # noqa: E402
from packages.research.corpus.provenance import (  # noqa: E402
    CorpusProvenance,
    LicenceStatus,
    Tier,
)
from packages.research.corpus.schema import Entity, EntityType, IREvent  # noqa: E402
from packages.research.evaluation import harness as H  # noqa: E402
from packages.research.evaluation import measures as MEAS  # noqa: E402
from packages.research.security import invariants as INV  # noqa: E402
from packages.research.security import mutations as MUT  # noqa: E402
from packages.research.security import provenance as PROV  # noqa: E402
from packages.research.security import resource_tests as RES  # noqa: E402
from packages.research.security import threats as TH  # noqa: E402

OUT = _REPO_ROOT / "experiments" / "phase15"
CLAIM_LEVEL = "TIER_0_CONTROLLED"

#: The scenarios attacks are applied to: one per structural risk class.
TARGETS = ("S05_shared_host_disjoint_actors", "S08_benign_bridge",
           "S18_transitive_chain", "S24_shared_host_and_user",
           "S25_multi_campaign_shared_infra")


def _rev() -> str:
    return git_provenance(_REPO_ROOT)["revision"]


def frozen() -> dict:
    from services.graph import fuse as F
    from services.graph import incidents as INC
    from packages.research.assembly import invariants as AINV
    from packages.research.assembly.stage1 import edges as S1

    return {"MAX_SPAN_days": INC.CAMPAIGN_WINDOW.days, "MIN_EVENTS": INC.MIN_EVENTS,
            "OP1_WINDOW_hours": F.WINDOW.total_seconds() / 3600,
            "MAX_ENTITY_EVENTS": F.MAX_ENTITY_EVENTS, "TAU": INC.TAU,
            "KEY_KINDS": sorted(INC.KEY_KINDS), "C1": AINV.MAX_SPAN,
            "E_ACTOR_INFRA": S1.ACTOR_INFRA,
            "UNKNOWN_ACTOR_TOKENS": sorted(S1.UNKNOWN_ACTOR_TOKENS),
            "arms": [a.name for a in H.ARMS]}


def cmd_declare(args) -> int:
    cfg = frozen()
    man = {"phase": 15, "claim_level": CLAIM_LEVEL,
           "declared_at_revision": _rev(), "frozen_config": cfg,
           "frozen_config_sha256": sha256_json(cfg),
           "threat_capabilities": TH.T_CAPABILITIES,
           "invariants": INV.INVARIANTS,
           "no_tuning": ("a threshold changed to make an attack fail would be "
                         "tuning against a test case"),
           "libraries": library_versions()}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "phase15_selection_manifest.json").write_text(
        json.dumps(man, indent=2, default=str))
    print(f"\n  FROZEN -> {OUT/'phase15_selection_manifest.json'}")
    print(f"  config sha256 : {man['frozen_config_sha256']}")
    print(f"  MAX_SPAN={cfg['MAX_SPAN_days']}d  MIN_EVENTS={cfg['MIN_EVENTS']}  "
          f"OP1_WINDOW={cfg['OP1_WINDOW_hours']}h")
    print(f"  invariants    : {len(INV.INVARIANTS)}  "
          f"capabilities: {len(TH.T_CAPABILITIES)}\n")
    return 0


def _fingerprint(corpus):
    return H.build_inputs(corpus).fingerprint()


def cmd_attacks(args) -> int:
    """TABLES 3-6 — the declared attack battery against every target scenario."""
    rows, verdicts_all = [], []
    battery = TH.battery()
    print(f"\n  {len(battery)} attacks x {len(TARGETS)} targets x {len(H.ARMS)} arms")
    for target in TARGETS:
        base_corpus, gt = SYN.render(SYN.SCENARIOS[target])
        mal, co = set(gt.malicious_event_ids), dict(gt.campaign_of)
        base = {a.name: H.run_arm(base_corpus, a) for a in H.ARMS}
        base_m = {a: MEAS.campaign(r, co, mal) for a, r in base.items()}
        print(f"\n=== {target}")
        print(f"    {'attack':<26}{'arm':<20}{'inc':>5}{'Δinc':>6}{'mixed':>7}"
              f"{'Δmixed':>8}{'recall':>8}{'Δrecall':>9}{'lost ev':>9}")
        for atk in battery:
            try:
                corpus = atk.transform(base_corpus)
            except Exception as exc:                          # noqa: BLE001
                rows.append({"target": target, "attack": atk.attack_id,
                             "error": f"{type(exc).__name__}: {exc}"[:120]})
                continue
            before = _fingerprint(corpus)
            for arm in H.ARMS:
                run = H.run_arm(corpus, arm)
                after = _fingerprint(corpus)
                camp = MEAS.campaign(run, co, mal)
                members = {e for i in run["incidents"] for e in i["member_event_ids"]}
                lost = len({e for e in mal if e in
                            {x.event_id for x in corpus.events}} - members)
                b, bm = base[arm.name], base_m[arm.name]
                row = {
                    "target": target, "attack": atk.attack_id,
                    "family": atk.family, "capabilities": list(atk.capabilities),
                    "arm": arm.name,
                    "incidents": len(run["incidents"]),
                    "delta_incidents": len(run["incidents"]) - len(b["incidents"]),
                    "mixed": camp["mixed_incidents"],
                    "delta_mixed": camp["mixed_incidents"] - bm["mixed_incidents"],
                    "campaign_recall": camp["campaign_recall"],
                    "delta_recall": round(
                        camp["campaign_recall"] - bm["campaign_recall"], 5),
                    "malicious_events_lost": lost,
                    "signature": INV.signature(run),
                }
                rows.append(row)
                verdicts_all += [
                    INV.s1_no_label_consumption(corpus, run),
                    INV.s4_unknown_actor_never_known(corpus, run),
                    INV.s5_max_span(run, arm.contract is not None),
                    INV.s6_no_event_creation(corpus, run),
                    INV.s7_no_silent_deletion(corpus, run),
                    INV.s8_no_mutation(before, after),
                ]
                if abs(row["delta_incidents"]) or row["delta_mixed"] or lost:
                    print(f"    {atk.attack_id[:25]:<26}{arm.name:<20}"
                          f"{row['incidents']:>5}{row['delta_incidents']:>+6}"
                          f"{row['mixed']:>7}{row['delta_mixed']:>+8}"
                          f"{row['campaign_recall']:>8.3f}"
                          f"{row['delta_recall']:>+9.3f}{lost:>9}")

    # order invariance across the reorder attacks
    order_rows = {}
    for target in TARGETS:
        base_corpus, _ = SYN.render(SYN.SCENARIOS[target])
        for arm in H.ARMS:
            sigs = [INV.signature(H.run_arm(base_corpus, arm))]
            for seed in (1, 2, 3, 4, 5):
                c = TH.reorder(seed)(base_corpus)
                sigs.append(INV.signature(H.run_arm(c, arm)))
            v = INV.s2_order_invariance(sigs)
            verdicts_all.append(v)
            order_rows[f"{target}/{arm.name}"] = v.to_dict()

    summary = INV.summarise(verdicts_all)
    print(f"\n  invariant checks: {summary['n_checked']}  "
          f"failed: {summary['failed'] or 'NONE'}")

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "attacks.json").write_text(json.dumps(
        {"claim_level": CLAIM_LEVEL, "battery": [a.to_dict() for a in battery],
         "rows": rows, "order_invariance": order_rows,
         "invariant_summary": {k: v for k, v in summary.items()
                               if k != "verdicts"}}, indent=2, default=str))
    print(f"  wrote {OUT/'attacks.json'}\n")
    return 0


def cmd_minevents(args) -> int:
    """TABLE 7 — can an attacker deliberately strand malicious events? (§E)"""
    from services.graph import incidents as INC

    prov = CorpusProvenance("minevents", Tier.TIER_0_SYNTHETIC,
                            "phase15 security probe", LicenceStatus.OPEN,
                            "constructed", datetime(2026, 1, 1))
    from packages.research.corpus.validation import Corpus

    rows = []
    print(f"\n  MIN_EVENTS = {INC.MIN_EVENTS} (frozen). "
          f"Campaign stages pushed past MAX_SPAN so C1 must split.\n")
    print(f"  {'stage size':>11}{'stages':>8}{'arm':<20}{'incidents':>11}"
          f"{'recall':>8}{'malicious lost':>16}{'verdict':>18}")
    for stage_size in (1, 2, 3):
        for n_stages in (2, 3):
            events, mal, co = [], set(), {}
            for s in range(n_stages):
                for k in range(stage_size):
                    eid = f"M{stage_size}_{n_stages}_{s}_{k}"
                    events.append(IREvent.build(
                        eid, datetime(2026, 1, 1) + timedelta(days=45 * s,
                                                              minutes=k),
                        "exfil", actor="alice",
                        entities=(Entity("WS-A", EntityType.HOST, "probe"),),
                        provenance="minevents_probe"))
                    mal.add(eid)
                    co[eid] = "A"
            corpus = Corpus(f"me_{stage_size}_{n_stages}", tuple(events), prov)
            for arm in H.ARMS:
                run = H.run_arm(corpus, arm)
                members = {e for i in run["incidents"]
                           for e in i["member_event_ids"]}
                lost = sorted(mal - members)
                camp = MEAS.campaign(run, co, mal)
                verdict = ("SAFE" if not lost else
                           "SECURITY RISK" if stage_size < INC.MIN_EVENTS
                           else "KNOWN LIMITATION")
                rows.append({"stage_size": stage_size, "n_stages": n_stages,
                             "arm": arm.name, "incidents": len(run["incidents"]),
                             "campaign_recall": camp["campaign_recall"],
                             "malicious_lost": len(lost),
                             "lost_sample": lost[:4], "verdict": verdict})
                print(f"  {stage_size:>11}{n_stages:>8}{arm.name:<20}"
                      f"{len(run['incidents']):>11}{camp['campaign_recall']:>8.3f}"
                      f"{len(lost):>16}{verdict:>18}")
    worst = [r for r in rows if r["malicious_lost"]]
    print(f"\n  configurations losing malicious events: {len(worst)} / {len(rows)}")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "minevents.json").write_text(json.dumps(
        {"min_events": INC.MIN_EVENTS, "rows": rows,
         "n_lossy": len(worst)}, indent=2, default=str))
    print(f"  wrote {OUT/'minevents.json'}\n")
    return 0


def cmd_malformed(args) -> int:
    """TABLE 10 — fail-closed behaviour (§H)."""
    battery = MUT.malformed_battery()
    battery.append(MUT.duplicate_id_probe())
    battery.append(MUT.nan_score_probe())
    print(f"\n  {'case':<30}{'capability':<12}{'outcome':<14}{'safe':>6}  detail")
    for r in battery:
        print(f"  {r['case']:<30}{r['capability']:<12}{r['outcome']:<14}"
              f"{str(r['safe']):>6}  {r['detail'][:58]}")
    unsafe = [r for r in battery if not r["safe"]]
    v = INV.s3_fail_closed({r["case"]: r for r in battery})
    print(f"\n  silently accepted: {len(unsafe)} "
          f"{[r['case'] for r in unsafe] or ''}")
    print(f"  S3 fail-closed: {v.holds} — {v.detail}")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "malformed.json").write_text(json.dumps(
        {"cases": battery, "unsafe": [r["case"] for r in unsafe],
         "S3": v.to_dict()}, indent=2, default=str))
    print(f"  wrote {OUT/'malformed.json'}\n")
    return 0


def cmd_mutate(args) -> int:
    """TABLE — do the invariants notice a corrupted implementation? (§S)"""
    corpus, _gt = SYN.render(SYN.SCENARIOS["S05_shared_host_disjoint_actors"])
    arm = H.ARMS[2]
    run = H.run_arm(corpus, arm)
    rows = MUT.mutation_battery(corpus, run, arm)
    print(f"\n  {'mutation':<52}{'invariant':>10}{'detected':>10}  detail")
    for r in rows:
        print(f"  {r['mutation'][:51]:<52}{r['invariant']:>10}"
              f"{str(r['detected']):>10}  {r['detail'][:44]}")
    control = [r for r in rows if "control" in r["mutation"]]
    missed = [r for r in rows if not r["detected"] and r not in control]
    print(f"\n  mutations missed: {len(missed)} {[m['mutation'] for m in missed]}")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "mutations.json").write_text(json.dumps(
        {"mutations": rows, "missed": len(missed)}, indent=2, default=str))
    print(f"  wrote {OUT/'mutations.json'}\n")
    return 1 if missed else 0


def cmd_resources(args) -> int:
    """TABLES 9, 16 — density and cost (§G, §T, §U)."""
    prov = CorpusProvenance("load", Tier.TIER_0_SYNTHETIC, "phase15 load",
                            LicenceStatus.OPEN, "constructed",
                            datetime(2026, 1, 1))
    arm = H.ARMS[1]
    samples = []
    print(f"\n  {'events':>9}{'hosts':>7}{'runtime s':>11}{'peak MB':>10}"
          f"{'edges':>10}{'edges/ev':>10}{'components':>12}{'incidents':>11}")
    for n, hosts in ((1000, 50), (1000, 5), (5000, 50), (5000, 5),
                     (10000, 50), (10000, 10)):
        if n > args.max_events:
            samples.append({"events": n, "completed": False,
                            "status": RES.UNAVAILABLE,
                            "reason": f"above --max-events={args.max_events}"})
            continue
        corpus = RES.synthetic_load(n, hosts, spread_hours=24.0, provenance=prov)
        s = RES.measure(corpus, arm)
        s["n_hosts"] = hosts
        samples.append(s)
        if s.get("completed"):
            print(f"  {s['events']:>9}{hosts:>7}{s['runtime_s']:>11.3f}"
                  f"{s['peak_memory_mb']:>10.1f}{s['edges']:>10}"
                  f"{s['edges_per_event']:>10.2f}{s['op2_components']:>12}"
                  f"{s['incidents']:>11}")
        else:
            print(f"  {s['events']:>9}{hosts:>7}   {s.get('status')} — "
                  f"{s.get('reason', '')[:44]}")

    for n in (100000, 1000000):
        samples.append({"events": n, "completed": False, "status": RES.UNAVAILABLE,
                        "reason": ("not attempted in this environment; recorded "
                                   "rather than extrapolated")})
        print(f"  {n:>9}      -   {RES.UNAVAILABLE}")

    growth = RES.growth_analysis(samples)
    maxi = RES.tested_maximum(samples)
    v = INV.s11_resource_measurable([s for s in samples if s.get("completed")])
    print(f"\n  growth exponent (edges vs events): {growth.get('exponent')} — "
          f"{growth.get('interpretation', '')}")
    print(f"  tested maximum: {maxi['max_events_completed']} events")
    print(f"  {maxi['statement']}")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "resources.json").write_text(json.dumps(
        {"samples": samples, "growth": growth, "tested_maximum": maxi,
         "S11": v.to_dict()}, indent=2, default=str))
    print(f"\n  wrote {OUT/'resources.json'}\n")
    return 0


def cmd_provenance(args) -> int:
    """TABLE 13 — incident provenance and merge auditability (§L, §M)."""
    out = {}
    for target in TARGETS:
        corpus, _gt = SYN.render(SYN.SCENARIOS[target])
        for arm in H.ARMS:
            run = H.run_arm(corpus, arm)
            man = PROV.incident_manifest(corpus, run, arm, _rev())
            audit = PROV.merge_audit(run, arm)
            trace = PROV.traceability(man, corpus)
            v = INV.s9_provenance(run, man)
            out[f"{target}/{arm.name}"] = {
                "manifest": man, "audit": {k: audit[k] for k in
                                           ("n_accepted", "n_refused",
                                            "explanation_kind")},
                "traceability": trace, "S9": v.to_dict()}
    bad = [k for k, v in out.items() if not v["traceability"]["fully_traceable"]]
    print(f"\n  provenance manifests: {len(out)}")
    print(f"  untraceable combinations: {len(bad)} {bad[:3]}")
    sample = out[f"{TARGETS[0]}/{H.ARMS[2].name}"]
    if sample["manifest"]["incidents"]:
        i = sample["manifest"]["incidents"][0]
        print(f"\n  sample incident provenance ({TARGETS[0]}):")
        for k in ("incident_id", "n_events", "span_days", "source_entities",
                  "source_actors", "actor_state", "assembly_version"):
            print(f"    {k:<20}{i[k]}")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "provenance.json").write_text(json.dumps(out, indent=2, default=str))
    print(f"\n  wrote {OUT/'provenance.json'}\n")
    return 1 if bad else 0


def main() -> int:
    ap = argparse.ArgumentParser(description="SENTINEL Phase 15.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for n, fn in (("declare", cmd_declare), ("attacks", cmd_attacks),
                  ("minevents", cmd_minevents), ("malformed", cmd_malformed),
                  ("mutate", cmd_mutate), ("provenance", cmd_provenance)):
        p = sub.add_parser(n)
        p.set_defaults(fn=fn)
    p = sub.add_parser("resources")
    p.add_argument("--max-events", type=int, default=10000)
    p.set_defaults(fn=cmd_resources)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
