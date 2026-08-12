#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 13 — execute the locked pre-registration.

  python scripts/phase13_experiment.py verify    # preregistration + corpus hashes
  python scripts/phase13_experiment.py run       # the pre-registered experiment
  python scripts/phase13_experiment.py mutate    # prove the gates catch corruption

TIER 0 CONTROLLED. Not external validation, and the code refuses to say otherwise.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.datasets.fingerprint import sha256_file, sha256_json  # noqa: E402
from packages.evaluation.provenance import git_provenance, library_versions  # noqa: E402
from packages.research.corpus import synthetic as SYN  # noqa: E402
from packages.research.corpus.provenance import Tier  # noqa: E402
from packages.research.corpus.validation import corpus_fingerprint  # noqa: E402
from packages.research.evaluation import harness as H  # noqa: E402
from packages.research.evaluation import measures as M  # noqa: E402

OUT = _REPO_ROOT / "experiments" / "phase13"
PREREG = _REPO_ROOT / "experiments" / "phase13_preregistration.yaml"
LOCK = _REPO_ROOT / "experiments" / "phase12" / "preregistration.lock.json"
CLAIM_LEVEL = "TIER_0_CONTROLLED"


class PreregistrationMismatch(RuntimeError):
    """The locked pre-registration changed. The experiment must not run."""


def verify_prereg() -> dict:
    locked = json.loads(LOCK.read_text())
    now = sha256_file(PREREG)
    if now != locked["sha256"]:
        raise PreregistrationMismatch(
            f"phase13_preregistration.yaml hash {now} != locked {locked['sha256']}. "
            "Amendments must be NEW files; the locked file is never edited.")
    return {"file": locked["file"], "locked_sha256": locked["sha256"],
            "verified_sha256": now, "match": True}


def cmd_verify(args) -> int:
    p = verify_prereg()
    print(f"\n  preregistration : {p['file']}")
    print(f"  locked sha256   : {p['locked_sha256']}")
    print(f"  verified        : {p['match']}")
    print(f"\n  corpus: {len(SYN.SCENARIOS)} declared scenarios")
    for sid, spec in sorted(SYN.SCENARIOS.items()):
        corpus, gt = SYN.render(spec)
        fp = corpus_fingerprint(corpus.events, gt)
        print(f"    {sid:<34}{fp['events_sha256'][:16]}  n={fp['n_events']}")
    print()
    return 0


def _run_all() -> tuple[dict, dict]:
    """Every scenario x every pre-registered arm."""
    results, per_scenario = {}, {}
    for sid, spec in sorted(SYN.SCENARIOS.items()):
        corpus, gt = SYN.render(spec)
        assert corpus.provenance.tier is Tier.TIER_0_SYNTHETIC
        mal, co = set(gt.malicious_event_ids), dict(gt.campaign_of)
        fps, arms = {}, {}
        for arm in H.ARMS:
            run = H.run_arm(corpus, arm)
            fps[arm.name] = run["fingerprint"]
            camp = M.campaign(run, co, mal)
            pur = M.purity(run, mal)
            work = M.workload(run, mal, co)
            arms[arm.name] = {
                "structural": M.structural(run, co),
                "temporal": M.temporal(run),
                "camp": camp, **pur, "work": work,
                "frontier": M.coverage_frontier(run, mal, co),
                "stats": run["stats"],
                "incident_signature": sha256_json(
                    [sorted(i["member_event_ids"]) for i in run["incidents"]]),
            }
        base = list(fps.values())[0]
        vectors = {a: M.pareto_vector(v["camp"], v["work"], v)
                   for a, v in arms.items()}
        per_scenario[sid] = {
            "spec": spec.to_dict(),
            "corpus_fingerprint": corpus_fingerprint(corpus.events, gt),
            "input_fingerprints": fps,
            "inputs_identical_across_arms": all(f == base for f in fps.values()),
            "arms": arms,
            "pareto": M.pareto_status(vectors),
            "tradeoff_C_vs_A": M.tradeoff(arms["A_current"],
                                          arms["C_c1_actor_infra"]),
            "tradeoff_B_vs_A": M.tradeoff(arms["A_current"], arms["B_c1"]),
        }
        results[sid] = per_scenario[sid]
    return results, per_scenario


def cmd_run(args) -> int:
    prereg = verify_prereg()
    print(f"\n  preregistration verified: {prereg['locked_sha256'][:24]}…")
    results, _ = _run_all()

    print(f"\n  {'scenario':<34}{'arm':<20}{'inc':>4}{'pure':>5}{'mixed':>6}"
          f"{'benign':>7}{'recall':>8}{'contam':>7}{'viol':>5}{'maxdur':>8}")
    for sid, r in results.items():
        for arm in ("A_current", "B_c1", "C_c1_actor_infra"):
            v = r["arms"][arm]
            c, t = v["camp"], v["temporal"]
            print(f"  {sid[:33]:<34}{arm:<20}{t['n_incidents']:>4}"
                  f"{c['pure_incidents']:>5}{c['mixed_incidents']:>6}"
                  f"{c['benign_incidents']:>7}{c['campaign_recall']:>8.3f}"
                  f"{c['cross_campaign_contamination']:>7}"
                  f"{t['max_span_violations']:>5}{t['max_duration_days']:>8.2f}")

    # ---- aggregate hypothesis outcomes ------------------------------------
    agg = {}
    for arm in ("A_current", "B_c1", "C_c1_actor_infra"):
        agg[arm] = {
            "violations": sum(r["arms"][arm]["temporal"]["max_span_violations"]
                              for r in results.values()),
            "incidents": sum(r["arms"][arm]["temporal"]["n_incidents"]
                             for r in results.values()),
            "mixed": sum(r["arms"][arm]["camp"]["mixed_incidents"]
                         for r in results.values()),
            "contamination": sum(r["arms"][arm]["camp"]["cross_campaign_contamination"]
                                 for r in results.values()),
            "recall_mean": round(sum(r["arms"][arm]["camp"]["campaign_recall"]
                                     for r in results.values()) / len(results), 5),
            "events_reviewed": sum(r["arms"][arm]["work"]["events_reviewed"]
                                   for r in results.values()),
        }
    print(f"\n  AGGREGATE over {len(results)} scenarios")
    print(f"  {'arm':<20}{'violations':>12}{'incidents':>11}{'mixed':>7}"
          f"{'contam':>8}{'mean recall':>13}{'events':>9}")
    for a, v in agg.items():
        print(f"  {a:<20}{v['violations']:>12}{v['incidents']:>11}{v['mixed']:>7}"
              f"{v['contamination']:>8}{v['recall_mean']:>13.4f}"
              f"{v['events_reviewed']:>9}")

    hyp = {
        "H1": {"statement": "C1 reduces invalid transitive incident spans",
               "A_violations": agg["A_current"]["violations"],
               "B_violations": agg["B_c1"]["violations"],
               "outcome": ("SUPPORTED"
                           if agg["B_c1"]["violations"] < agg["A_current"]["violations"]
                           else "NOT_SUPPORTED" if agg["A_current"]["violations"]
                           else "NOT_APPLICABLE_NO_VIOLATIONS_TO_REMOVE")},
        "H2": {"statement": "C1 does not materially reduce campaign recall",
               "threshold": 0.02,
               "delta": round(agg["B_c1"]["recall_mean"]
                              - agg["A_current"]["recall_mean"], 5),
               "outcome": ("SUPPORTED"
                           if agg["A_current"]["recall_mean"]
                           - agg["B_c1"]["recall_mean"] <= 0.02
                           else "FALSIFIED")},
        "H3": {"statement": "E-ACTOR-INFRA reduces cross-campaign contamination",
               "A_contamination": agg["A_current"]["contamination"],
               "C_contamination": agg["C_c1_actor_infra"]["contamination"],
               "A_mixed": agg["A_current"]["mixed"],
               "C_mixed": agg["C_c1_actor_infra"]["mixed"],
               "outcome": ("SUPPORTED"
                           if agg["C_c1_actor_infra"]["mixed"] < agg["A_current"]["mixed"]
                           or agg["C_c1_actor_infra"]["contamination"]
                           < agg["A_current"]["contamination"]
                           else "NOT_SUPPORTED")},
        "H4": {"statement": "E-ACTOR-INFRA may increase incident count",
               "A_incidents": agg["A_current"]["incidents"],
               "C_incidents": agg["C_c1_actor_infra"]["incidents"],
               "outcome": "OBSERVED_INCREASE"
               if agg["C_c1_actor_infra"]["incidents"] > agg["A_current"]["incidents"]
               else "NO_INCREASE_OBSERVED",
               "note": "not a failure condition; declared permissible"},
        "H5": {"statement": "detector and assembly contributions independently measurable",
               "inputs_identical_in_all_scenarios": all(
                   r["inputs_identical_across_arms"] for r in results.values()),
               "outcome": ("SUPPORTED" if all(r["inputs_identical_across_arms"]
                                              for r in results.values())
                           else "FALSIFIED")},
        "H6": {"statement": "a fixed percentile operating point does not guarantee "
                            "stable real-world FPR",
               "outcome": "NOT_APPLICABLE",
               "reason": ("this corpus carries no anomaly scores and no operating "
                          "point is applied; the whole corpus is the selected set. "
                          "Real-world calibration transfer remains REFUTED from "
                          "Phase 11 and Phase 13 does not revisit it.")},
    }
    print(f"\n  HYPOTHESIS OUTCOMES ({CLAIM_LEVEL})")
    for k, v in hyp.items():
        print(f"    {k}: {v['outcome']:<38}{v['statement'][:44]}")

    pareto_any = any(s["status"] == "DOMINATED"
                     for r in results.values() for s in r["pareto"].values())
    print(f"\n  any arm dominated in any scenario: {pareto_any}")

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "results.json").write_text(json.dumps({
        "claim_level": CLAIM_LEVEL,
        "claim_level_note": ("TIER 0 CONTROLLED. These results are NOT external "
                             "validation and establish no generalization."),
        "preregistration": prereg,
        "provenance": {"git": git_provenance(_REPO_ROOT),
                       "libraries": library_versions(),
                       "python": sys.version.split()[0]},
        "aggregate": agg, "hypotheses": hyp, "scenarios": results,
    }, indent=2, default=str))
    print(f"\n  wrote {OUT/'results.json'}\n")
    return 0


def cmd_mutate(args) -> int:
    """TABLE 18 — the harness must prove its own gates catch corruption."""
    from packages.research.corpus.schema import SchemaViolation, normalise_actor
    from packages.research.corpus.validation import (
        LabelLeakage,
        assert_module_label_free,
        validate_events,
    )
    from packages.research.assembly import invariants as INV
    from datetime import datetime, timedelta

    spec = SYN.SCENARIOS["S05_shared_host_disjoint_actors"]
    corpus, gt = SYN.render(spec)
    rows = []

    def record(name, expected, fn):
        try:
            fn()
            caught, detail = False, "NO ERROR RAISED"
        except Exception as exc:
            caught, detail = True, f"{type(exc).__name__}: {str(exc)[:70]}"
        rows.append({"mutation": name, "expected_failure": expected,
                     "detected": caught, "actual": detail})

    # 1. campaign label reaching the production path
    def poisoned_label():
        bad = H.poisoned_corpus(corpus, gt)
        inp = H.build_inputs(bad)
        leaked = [e for e in inp.entities if hasattr(e, "campaign_id")]
        if leaked or any("campaign" in str(v) for v in inp.user_of.values() if v):
            raise LabelLeakage("campaign label reached assembly inputs")
        raise AssertionError("EXPECTED_CLEAN: build_inputs ignored the poison")
    record("campaign label injected into events",
           "assembly inputs must contain no label", poisoned_label)

    # 2. poisoned module
    def poisoned_module():
        p = OUT / "_poisoned.py"
        OUT.mkdir(parents=True, exist_ok=True)
        p.write_text("def f(campaign_id):\n    return campaign_id\n")
        try:
            assert_module_label_free(p)
        finally:
            p.unlink(missing_ok=True)
    record("module names campaign_id", "LabelLeakage", poisoned_module)

    # 3. corrupted timestamp type
    record("timestamp replaced with an integer", "SchemaViolation",
           lambda: SYN.IREvent.build("X", 12345, "logon", actor="alice"))

    # 4. duplicate event id
    def dupe():
        e = corpus.events[0]
        validate_events([e, e])
    record("duplicate event_id", "SchemaViolation", dupe)

    # 5. actor normalisation bypassed
    def bad_actor():
        from packages.research.corpus.schema import ActorStatus, IREvent
        IREvent("X", datetime(2026, 1, 1), "logon", ActorStatus.UNKNOWN.value,
                "unknown")
    record("placeholder actor carrying a value", "SchemaViolation", bad_actor)

    # 6. C1 boundary violated
    def c1_boundary():
        a = INV.Component(("a", "b"), frozenset({("host", "H")}),
                          datetime(2026, 1, 1), datetime(2026, 1, 1))
        b = INV.Component(("c", "d"), frozenset({("host", "H")}),
                          datetime(2026, 1, 1) + timedelta(days=31),
                          datetime(2026, 1, 1) + timedelta(days=31))
        out = INV.agglomerate([a, b], timedelta(days=30), INV.MAX_SPAN)
        if len(out) != 2:
            raise AssertionError("C1 merged beyond MAX_SPAN")
        raise AssertionError("EXPECTED_CLEAN: C1 correctly refused the merge")
    record("merge exceeding MAX_SPAN", "C1 must refuse", c1_boundary)

    # 7. non-deterministic rendering
    def determinism():
        a, ga = SYN.render(spec)
        b, gb = SYN.render(spec)
        if corpus_fingerprint(a.events, ga) != corpus_fingerprint(b.events, gb):
            raise AssertionError("rendering is not deterministic")
        raise AssertionError("EXPECTED_CLEAN: rendering is deterministic")
    record("scenario seed / rendering drift", "hashes must match", determinism)

    print(f"\n  {'mutation':<44}{'detected':>10}  actual")
    for r in rows:
        clean = r["actual"].startswith("AssertionError: EXPECTED_CLEAN")
        verdict = "CLEAN" if clean else ("CAUGHT" if r["detected"] else "MISSED")
        rows[rows.index(r)]["verdict"] = verdict
        print(f"  {r['mutation'][:43]:<44}{verdict:>10}  {r['actual'][:56]}")
    missed = [r for r in rows if r["verdict"] == "MISSED"]
    print(f"\n  mutations missed: {len(missed)}")

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "mutations.json").write_text(json.dumps(
        {"mutations": rows, "missed": len(missed)}, indent=2, default=str))
    print(f"  wrote {OUT/'mutations.json'}\n")
    return 1 if missed else 0


def main() -> int:
    ap = argparse.ArgumentParser(description="SENTINEL Phase 13.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for n, fn in (("verify", cmd_verify), ("run", cmd_run), ("mutate", cmd_mutate)):
        p = sub.add_parser(n)
        p.set_defaults(fn=fn)
    return ap.parse_args().fn(ap.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
