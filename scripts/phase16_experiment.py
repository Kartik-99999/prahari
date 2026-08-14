#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 16 — sparse-attack evidence retention.

  python scripts/phase16_experiment.py verify     # preregistration hash
  python scripts/phase16_experiment.py reproduce  # SEC-01 reproduction (mandatory)
  python scripts/phase16_experiment.py sweep      # spacing sweep x mitigations
  python scripts/phase16_experiment.py structures # 10 campaign structures
  python scripts/phase16_experiment.py adversarial# Phase 15 battery x mitigations
  python scripts/phase16_experiment.py mutate     # do R1-R12 notice corruption?
  python scripts/phase16_experiment.py resources  # bounded storage and cost

TIER_0_CONTROLLED. No threshold is changed; the assembly arms are frozen.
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

from packages.datasets.fingerprint import sha256_file, sha256_json  # noqa: E402
from packages.evaluation.provenance import git_provenance, library_versions  # noqa: E402
from packages.research.corpus.provenance import (  # noqa: E402
    CorpusProvenance,
    LicenceStatus,
    Tier,
)
from packages.research.corpus.schema import Entity, EntityType, IREvent  # noqa: E402
from packages.research.corpus.validation import Corpus  # noqa: E402
from packages.research.evaluation import harness as H  # noqa: E402
from packages.research.evidence import invariants as R  # noqa: E402
from packages.research.evidence import layer as EV  # noqa: E402

OUT = _REPO_ROOT / "experiments" / "phase16"
PREREG = _REPO_ROOT / "experiments" / "phase16_preregistration.yaml"
LOCK = OUT / "preregistration.lock.json"
CLAIM_LEVEL = "TIER_0_CONTROLLED"
T0 = datetime(2026, 1, 1)

#: Declared spacing sweep (hours). 48.0167 = 48h+1min, 720.0167 = 30d+1min.
SPACINGS = (0, 1, 6, 12, 24, 48, 48.0167, 72, 168, 336, 720, 720.0167, 1440, 2160)
MITIGATIONS = EV.MITIGATIONS
PROV = CorpusProvenance("p16", Tier.TIER_0_SYNTHETIC, "phase16", LicenceStatus.OPEN,
                        "constructed", T0)


class PreregMismatch(RuntimeError):
    """The locked pre-registration changed; the experiment must not run."""


def verify() -> dict:
    now = sha256_file(PREREG)
    if not LOCK.exists():
        OUT.mkdir(parents=True, exist_ok=True)
        LOCK.write_text(json.dumps(
            {"file": "experiments/phase16_preregistration.yaml", "sha256": now,
             "policy": "IMMUTABLE — amendments are new files, never edits"},
            indent=2))
        return {"locked_now": True, "sha256": now, "match": True}
    locked = json.loads(LOCK.read_text())
    if now != locked["sha256"]:
        raise PreregMismatch(
            f"pre-registration hash {now} != locked {locked['sha256']}")
    return {"locked_now": False, "sha256": now, "match": True}


def sparse_corpus(stage_size: int, n_stages: int, gap_hours: float,
                  actor="alice", host="WS-A", campaign="A", cid="sparse"):
    """A campaign of `n_stages` stages `gap_hours` apart. Nothing else varies."""
    ev, mal, co = [], set(), {}
    for s in range(n_stages):
        for k in range(stage_size):
            eid = f"{cid}_{s}_{k}"
            ev.append(IREvent.build(
                eid, T0 + timedelta(hours=gap_hours * s, minutes=k), "exfil",
                actor=actor,
                entities=(Entity(host, EntityType.HOST, "probe"),),
                provenance="phase16"))
            mal.add(eid)
            co[eid] = campaign
    return Corpus(cid, tuple(ev), PROV), mal, co


def _evaluate(corpus, mal, co, arm, mitigation, expected_incidents=None,
              now=None) -> dict:
    base = H.run_arm(corpus, arm)
    before = H.build_inputs(corpus).fingerprint()
    ret = EV.apply_mitigation(corpus, base, mitigation, now=now)
    after = H.build_inputs(corpus).fingerprint()
    loss = R.evidence_loss(corpus, ret, mal)
    link = R.false_linkage(ret, co, mal, expected_incidents)
    verdicts = [
        R.r1_no_silent_deletion(corpus, ret, mal),
        R.r2_no_incident_creation(base, ret),
        R.r3_no_incident_merging(base, ret),
        R.r4_no_source_mutation(before, after),
        R.r6_provenance(ret), R.r7_no_label_access(), R.r9_bounded(ret),
        R.r10_max_span(ret, base["inputs"].ts, arm.contract is not None),
        R.r11_actor_infra_off(arm.name, selected=True),
        R.r12_semantics_unchanged(base, ret),
    ]
    return {"arm": arm.name, "mitigation": mitigation,
            "evidence_loss": loss, "false_linkage": link,
            "retention": ret.to_dict(),
            "invariants": [v.to_dict() for v in verdicts],
            "failed_invariants": sorted({v.invariant for v in verdicts
                                         if not v.holds}),
            "signature": R.signature(ret)}


def cmd_verify(args) -> int:
    v = verify()
    print(f"\n  pre-registration sha256: {v['sha256']}")
    print(f"  {'locked now' if v['locked_now'] else 'verified against lock'}\n")
    return 0


def cmd_reproduce(args) -> int:
    """TABLE 2 — SEC-01 reproduction. Mandatory before anything else."""
    verify()
    rows = []
    print(f"\n  SEC-01 reproduction: stages 45 days apart, MIN_EVENTS frozen at 2")
    print(f"  {'stage size':>11}{'arm':<20}{'incidents':>11}{'malicious lost':>16}"
          f"{'recall':>8}{'reproduced':>12}")
    for stage_size in (1, 2):
        corpus, mal, co = sparse_corpus(stage_size, 3, 45 * 24, cid=f"sec01_{stage_size}")
        for arm in H.ARMS:
            r = _evaluate(corpus, mal, co, arm, "M0")
            loss = r["evidence_loss"]
            recall = round(loss["malicious_in_incidents"] / max(1, loss["malicious_present"]), 3)
            repro = stage_size == 1 and loss["malicious_lost"] == loss["malicious_present"]
            rows.append({"stage_size": stage_size, **r, "recall": recall,
                         "sec01_reproduced": repro})
            print(f"  {stage_size:>11}{arm.name:<20}"
                  f"{r['retention']['n_incidents']:>11}"
                  f"{loss['malicious_lost']:>16}{recall:>8.3f}"
                  f"{str(repro):>12}")
    ok = [r for r in rows if r["stage_size"] == 1]
    reproduced = all(r["sec01_reproduced"] for r in ok)
    print(f"\n  SEC-01 reproduced under all three arms: {reproduced}")
    if not reproduced:
        print("  STOP — SEC-01 could not be reproduced; investigate before proceeding")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "reproduction.json").write_text(json.dumps(
        {"reproduced": reproduced, "rows": rows}, indent=2, default=str))
    print(f"  wrote {OUT/'reproduction.json'}\n")
    return 0 if reproduced else 1


def cmd_sweep(args) -> int:
    """TABLES 4, 6, 7 — spacing sweep x mitigations."""
    verify()
    rows = []
    print(f"\n  spacing sweep (stage size 1 — the SEC-01 shape). "
          f"Windows unchanged: OP1=48h, CAMPAIGN_WINDOW=30d\n")
    print(f"  {'gap h':>10}{'mitigation':<12}{'incidents':>11}{'evidence recs':>15}"
          f"{'malicious lost':>16}{'orphaned':>10}{'false linkage':>15}")
    for gap in SPACINGS:
        corpus, mal, co = sparse_corpus(1, 3, gap, cid=f"sw{gap}")
        for m in MITIGATIONS:
            r = _evaluate(corpus, mal, co, H.ARMS[1], m)
            rows.append({"gap_hours": gap, **r})
            l, k = r["evidence_loss"], r["false_linkage"]
            print(f"  {gap:>10}{m:<12}{r['retention']['n_incidents']:>11}"
                  f"{r['retention']['n_evidence_records']:>15}"
                  f"{l['malicious_lost']:>16}{l['malicious_orphaned']:>10}"
                  f"{k['false_linkage_total']:>15}")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "sweep.json").write_text(json.dumps(
        {"claim_level": CLAIM_LEVEL, "spacings": list(SPACINGS), "rows": rows},
        indent=2, default=str))
    print(f"\n  wrote {OUT/'sweep.json'}\n")
    return 0


def _structures():
    """TABLE 5 — the ten declared campaign structures."""
    out = {}
    out["single_campaign"] = sparse_corpus(2, 3, 24, cid="st1")
    c, m, co = sparse_corpus(2, 2, 24, cid="st2a")
    c2, m2, co2 = sparse_corpus(2, 2, 24, actor="bob", host="WS-B",
                                campaign="B", cid="st2b")
    out["two_campaigns"] = (Corpus("st2", c.events + c2.events, PROV),
                            m | m2, {**co, **co2})
    c3, m3, co3 = sparse_corpus(2, 2, 24, actor="carol", host="WS-C",
                                campaign="C", cid="st2c")
    out["three_campaigns"] = (Corpus("st3", c.events + c2.events + c3.events, PROV),
                              m | m2 | m3, {**co, **co2, **co3})
    ev, mal, co = [], set(), {}
    for i, a in enumerate(("alice", "bob", "carol")):
        eid = f"ma_{i}"
        ev.append(IREvent.build(eid, T0 + timedelta(hours=i), "exfil", actor=a,
                                entities=(Entity("SRV", EntityType.HOST, "p"),)))
        mal.add(eid)
        co[eid] = "A"
    out["one_campaign_multi_actor"] = (Corpus("st4", tuple(ev), PROV), mal, co)
    ev, mal, co = [], set(), {}
    for i, a in enumerate(("alice", "bob")):
        for k in range(2):
            eid = f"mc_{i}_{k}"
            ev.append(IREvent.build(eid, T0 + timedelta(hours=i * 2 + k), "exfil",
                                    actor=a,
                                    entities=(Entity("SRV", EntityType.HOST, "p"),)))
            mal.add(eid)
            co[eid] = chr(ord("A") + i)
    out["multi_campaign_shared_host"] = (Corpus("st5", tuple(ev), PROV), mal, co)
    for name, bridge_actor, mark in (("benign_bridge", "bridge", False),
                                     ("malicious_bridge", "alice", True)):
        base, mal_b, co_b = sparse_corpus(2, 2, 24 * 40, cid=f"st_{name}")
        b = IREvent.build(f"{name}_br", T0 + timedelta(days=20), "logon",
                          actor=bridge_actor,
                          entities=(Entity("WS-A", EntityType.HOST, "p"),))
        mal_c = set(mal_b) | ({b.event_id} if mark else set())
        co_c = dict(co_b) | ({b.event_id: "A"} if mark else {})
        out[name] = (Corpus(name, base.events + (b,), PROV), mal_c, co_c)
    ev, mal, co = [], set(), {}
    for i, host in enumerate(("WS-1", "WS-2", "WS-3", "WS-4")):
        eid = f"lat_{i}"
        ev.append(IREvent.build(eid, T0 + timedelta(days=40 * i), "logon",
                                actor="alice",
                                entities=(Entity(host, EntityType.HOST, "p"),)))
        mal.add(eid)
        co[eid] = "A"
    out["sparse_lateral_movement"] = (Corpus("st8", tuple(ev), PROV), mal, co)
    ev, mal, co = [], set(), {}
    for i, a in enumerate(("alice", "bob", "carol")):
        eid = f"cred_{i}"
        ev.append(IREvent.build(eid, T0 + timedelta(days=40 * i), "auth", actor=a,
                                entities=(Entity("DC01", EntityType.HOST, "p"),)))
        mal.add(eid)
        co[eid] = "A"
    out["sparse_credential_theft"] = (Corpus("st9", tuple(ev), PROV), mal, co)
    e = IREvent.build("iso_0", T0, "exfil", actor="alice",
                      entities=(Entity("WS-Z", EntityType.HOST, "p"),))
    out["isolated_malicious_event"] = (Corpus("st10", (e,), PROV), {"iso_0"},
                                       {"iso_0": "A"})
    return out


def cmd_structures(args) -> int:
    verify()
    rows = {}
    print(f"\n  {'structure':<30}{'mitigation':<12}{'inc':>5}{'ev recs':>9}"
          f"{'lost':>6}{'orphaned':>10}{'false linkage':>15}{'R fails':>10}")
    for name, (corpus, mal, co) in _structures().items():
        rows[name] = {}
        for m in MITIGATIONS:
            r = _evaluate(corpus, mal, co, H.ARMS[1], m)
            rows[name][m] = r
            l, k = r["evidence_loss"], r["false_linkage"]
            print(f"  {name:<30}{m:<12}{r['retention']['n_incidents']:>5}"
                  f"{r['retention']['n_evidence_records']:>9}"
                  f"{l['malicious_lost']:>6}{l['malicious_orphaned']:>10}"
                  f"{k['false_linkage_total']:>15}"
                  f"{str(r['failed_invariants'] or '-'):>10}")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "structures.json").write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {OUT/'structures.json'}\n")
    return 0


def cmd_adversarial(args) -> int:
    """TABLE 14 — the Phase 15 battery against every mitigation."""
    verify()
    from packages.research.corpus import synthetic as SYN
    from packages.research.security import threats as TH

    rows, all_fail = [], set()
    targets = ("S05_shared_host_disjoint_actors", "S08_benign_bridge",
               "S18_transitive_chain")
    battery = TH.battery()
    print(f"\n  {len(battery)} attacks x {len(targets)} targets x "
          f"{len(MITIGATIONS)} mitigations")
    for t in targets:
        corpus, gt = SYN.render(SYN.SCENARIOS[t])
        mal, co = set(gt.malicious_event_ids), dict(gt.campaign_of)
        for atk in battery:
            try:
                c = atk.transform(corpus)
            except Exception:                                  # noqa: BLE001
                continue
            for m in MITIGATIONS:
                r = _evaluate(c, mal, co, H.ARMS[1], m)
                r["target"], r["attack"] = t, atk.attack_id
                rows.append(r)
                all_fail |= set(r["failed_invariants"])
    print(f"\n  evaluations: {len(rows)}")
    print(f"  invariants failing anywhere: {sorted(all_fail) or 'NONE'}")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "adversarial.json").write_text(json.dumps(
        {"n_evaluations": len(rows), "failed_invariants": sorted(all_fail),
         "rows": rows[:400]}, indent=2, default=str))
    print(f"  wrote {OUT/'adversarial.json'}\n")
    return 0


def cmd_mutate(args) -> int:
    """TABLE 15 — do R1-R12 notice a corrupted evidence layer?"""
    verify()
    corpus, mal, co = sparse_corpus(1, 3, 45 * 24, cid="mut")
    base = H.run_arm(corpus, H.ARMS[1])
    ret = EV.apply_mitigation(corpus, base, "M1")
    rows = []

    def rec(name, inv, fn):
        try:
            v = fn()
            detected, detail = not v.holds, v.detail
        except Exception as exc:                               # noqa: BLE001
            detected, detail = True, f"{type(exc).__name__}: {str(exc)[:70]}"
        rows.append({"mutation": name, "invariant": inv,
                     "detected": detected, "detail": detail[:110]})

    class _R(EV.Retention):
        pass

    bad = EV.Retention("M1", [{"member_event_ids": ["x"], "incident_score": 1.0}]
                       + list(ret.incidents), orphans=ret.orphans)
    rec("orphan promoted to an incident", "R2",
        lambda: R.r2_no_incident_creation(base, bad))
    rec("orphan merges two incidents", "R3",
        lambda: R.r3_no_incident_merging(base, bad))
    rec("evidence layer mutates a source event", "R4",
        lambda: R.r4_no_source_mutation({"ts": "a"}, {"ts": "b"}))
    rec("non-deterministic evidence output", "R5",
        lambda: R.r5_deterministic(["a", "b"]))
    rec("deterministic output (control)", "R5",
        lambda: R.r5_deterministic(["a", "a"]))
    stripped = EV.Retention("M1", ret.incidents, orphans=[
        EV.OrphanObservation(EV.ORPHAN, o.event_ids, o.first_seen, o.last_seen,
                             o.entities, o.actor_status, o.actor_values,
                             o.reason, o.confidence, "")
        for o in ret.orphans])
    rec("evidence record without provenance", "R6",
        lambda: R.r6_provenance(stripped))
    poisoned = OUT / "_poisoned_layer.py"
    OUT.mkdir(parents=True, exist_ok=True)
    poisoned.write_text("def leak(campaign_of):\n    return campaign_of\n")

    def _r7():
        try:
            return R.r7_no_label_access(poisoned)
        finally:
            poisoned.unlink(missing_ok=True)
    rec("labels reachable from the evidence layer", "R7", _r7)
    rec("clean evidence layer (control)", "R7",
        lambda: R.r7_no_label_access())
    rec("duplicate amplification", "R8",
        lambda: R.r8_duplicate_resistance(
            EV.Retention("M1", [], orphans=ret.orphans[:1]),
            EV.Retention("M1", [], orphans=ret.orphans * 20), 2))
    huge = EV.EvidenceQueue(max_records=2)
    huge.records = list(ret.orphans) * 10
    rec("unbounded queue", "R9",
        lambda: R.r9_bounded(EV.Retention("M2", [], queue=huge)))
    rec("MAX_SPAN bypassed for an incident", "R10",
        lambda: R.r10_max_span(
            EV.Retention("M1", [{"member_event_ids": ["a", "b"]}]),
            {"a": T0, "b": T0 + timedelta(days=400)}, True))
    rec("incident semantics silently changed", "R12",
        lambda: R.r12_semantics_unchanged(base, bad))

    print(f"\n  {'mutation':<46}{'invariant':>10}{'detected':>10}  detail")
    for r in rows:
        print(f"  {r['mutation'][:45]:<46}{r['invariant']:>10}"
              f"{str(r['detected']):>10}  {r['detail'][:40]}")
    missed = [r for r in rows
              if not r["detected"] and "control" not in r["mutation"]]
    print(f"\n  mutations missed: {len(missed)} {[m['mutation'] for m in missed]}")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "mutations.json").write_text(json.dumps(
        {"mutations": rows, "missed": len(missed)}, indent=2, default=str))
    print(f"  wrote {OUT/'mutations.json'}\n")
    return 1 if missed else 0


def cmd_resources(args) -> int:
    """TABLE 13 — bounded storage and cost."""
    verify()
    import gc
    import time
    import tracemalloc

    samples = []
    print(f"\n  {'events':>9}{'mitigation':<12}{'runtime s':>11}{'peak MB':>10}"
          f"{'ev records':>12}{'bounded':>9}")
    for n in (1000, 10000, 100000):
        if n > args.max_events:
            samples.append({"events": n, "status": "PERFORMANCE_TEST_UNAVAILABLE",
                            "reason": f"above --max-events={args.max_events}"})
            print(f"  {n:>9}   PERFORMANCE_TEST_UNAVAILABLE")
            continue
        ev = tuple(IREvent.build(
            f"R{i:07d}", T0 + timedelta(days=40 * i), "exfil", actor=f"u{i}",
            entities=(Entity(f"H{i}", EntityType.HOST, "load"),))
            for i in range(n))
        corpus = Corpus(f"res{n}", ev, PROV)
        base = H.run_arm(corpus, H.ARMS[1])
        for m in ("M1", "M2"):
            gc.collect()
            tracemalloc.start()
            t0 = time.perf_counter()
            ret = EV.apply_mitigation(corpus, base, m, now=T0 + timedelta(days=400))
            el = time.perf_counter() - t0
            _c, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            v = R.r9_bounded(ret)
            s = {"events": n, "mitigation": m, "runtime_s": round(el, 4),
                 "peak_memory_mb": round(peak / 1_048_576, 3),
                 "evidence_records": ret.evidence_record_count(),
                 "bounded": v.holds, "queue": ret.queue.to_dict() if ret.queue else None}
            samples.append(s)
            print(f"  {n:>9}{m:<12}{s['runtime_s']:>11.3f}"
                  f"{s['peak_memory_mb']:>10.1f}{s['evidence_records']:>12}"
                  f"{str(s['bounded']):>9}")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "resources.json").write_text(json.dumps(
        {"samples": samples,
         "note": ("sizes not executed are recorded, never extrapolated; no "
                  "production scalability is claimed")}, indent=2, default=str))
    print(f"\n  wrote {OUT/'resources.json'}\n")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="SENTINEL Phase 16.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for n, fn in (("verify", cmd_verify), ("reproduce", cmd_reproduce),
                  ("sweep", cmd_sweep), ("structures", cmd_structures),
                  ("adversarial", cmd_adversarial), ("mutate", cmd_mutate)):
        p = sub.add_parser(n)
        p.set_defaults(fn=fn)
    p = sub.add_parser("resources")
    p.add_argument("--max-events", type=int, default=10000)
    p.set_defaults(fn=cmd_resources)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
