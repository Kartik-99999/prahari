#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 14 — independent incident-response validation.

  python scripts/phase14_experiment.py declare     # freeze + hash the config
  python scripts/phase14_experiment.py inventory   # candidate registry + gates
  python scripts/phase14_experiment.py populations # TIER 0 risk characterisation
  python scripts/phase14_experiment.py regress     # Phase 13 regression

The external track is expected to end UNAVAILABLE. The population track prices
the two Phase 13 risks and is TIER_0_CONTROLLED — never external validation.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.datasets.fingerprint import sha256_json  # noqa: E402
from packages.evaluation.provenance import git_provenance, library_versions  # noqa: E402
from packages.research.corpus.provenance import Tier  # noqa: E402
from packages.research.evaluation import harness as H  # noqa: E402
from packages.research.evaluation import measures as M  # noqa: E402
from packages.research.external_incident import gate as G  # noqa: E402
from packages.research.external_incident import populations as P  # noqa: E402

OUT = _REPO_ROOT / "experiments" / "phase14"
CLAIM_LEVEL = "TIER_0_CONTROLLED"


def candidates() -> dict:
    """The candidate registry (§D).

    Everything on disk is ACQUIRED_AND_VERIFIED and was measured in Phases 11-12.
    Everything else is DOCUMENTED_NOT_ACQUIRED: this environment has no
    acquisition path, so those entries record what public documentation says and
    are explicitly NOT measurements. They may not enter the evaluation.
    """
    V = G.VerificationStatus
    A = "AVAILABLE"
    U = "UNAVAILABLE"
    UNK = "UNKNOWN"

    def cap(**kw):
        return {k: v for k, v in kw.items()}

    out = {}

    # ---- acquired and measured (Phases 11-12) ----------------------------
    for did, src in (
        ("cicids2017.ddos", "Canadian Institute for Cybersecurity"),
        ("cicids2017.portscan", "Canadian Institute for Cybersecurity"),
    ):
        out[did] = G.Candidate(
            did, src, V.ACQUIRED_AND_VERIFIED, licence="ATTRIBUTION",
            provenance="MachineLearningCSV release; fingerprint locked in Phase 1",
            generator="CIC testbed", acquisition="local file, sha256 verified",
            capabilities=cap(timestamps=U, entities=U, actors=U,
                             campaign_labels=U, incident_labels=U,
                             benign_context=A, malicious_context=A,
                             multi_actor_campaigns=U, shared_infrastructure=U,
                             independent_provenance=A, annotation_provenance="PARTIAL",
                             licensing=A, redistribution=A),
            notes="flow features only; header carries no time/source/user")
    out["ton_iot.network"] = G.Candidate(
        "ton_iot.network", "UNSW Canberra", V.ACQUIRED_AND_VERIFIED,
        licence="RESEARCH_ONLY", provenance="train_test_network.csv, sha256 verified",
        generator="TON_IoT testbed", acquisition="local file",
        capabilities=cap(timestamps=U, entities=A, actors=U, campaign_labels=U,
                         incident_labels=U, benign_context=A, malicious_context=A,
                         multi_actor_campaigns=U, shared_infrastructure=UNK,
                         independent_provenance=A, annotation_provenance="PARTIAL",
                         licensing=A, redistribution="PARTIAL"),
        notes="src_ip/dst_ip present; no timestamp; http_user_agent is not an actor")
    out["hai.21_03"] = G.Candidate(
        "hai.21_03", "HAI 21.03 HIL ICS testbed", V.ACQUIRED_AND_VERIFIED,
        licence="OPEN", provenance="train*/test*.csv.gz, sha256 verified",
        generator="HAI HIL testbed", acquisition="local files",
        capabilities=cap(timestamps=A, entities=U, actors=U, campaign_labels=U,
                         incident_labels=U, benign_context=A, malicious_context=A,
                         multi_actor_campaigns=U, shared_infrastructure=U,
                         independent_provenance=A, annotation_provenance="PARTIAL",
                         licensing=A, redistribution=A),
        notes="time + 80 sensor channels; NO entities of any kind")

    # ---- PRAHARÍ's own, recorded so its tier is never ambiguous ----------
    out["phase12.synthetic_ir"] = G.Candidate(
        "phase12.synthetic_ir", "PRAHARÍ SENTINEL Phase 12 generator",
        V.ACQUIRED_AND_VERIFIED, licence="OPEN",
        provenance="deterministically rendered in-repo",
        generator="prahari phase12.synthetic generator",
        acquisition="generated locally",
        capabilities=cap(timestamps=A, entities=A, actors=A, campaign_labels=A,
                         incident_labels=A, benign_context=A, malicious_context=A,
                         multi_actor_campaigns=A, shared_infrastructure=A,
                         independent_provenance=U, annotation_provenance=A,
                         licensing=A, redistribution=A),
        notes="TIER 0; satisfies every capability and is NOT independent")

    # ---- documented leads, NOT acquired, NOT evidence ---------------------
    for did, src, why in (
        ("purple_team_exercise_corpus", "generic class: purple-team exercise records",
         "would carry authenticated principals and exercise-derived campaign "
         "annotation at GOLD confidence"),
        ("cyber_range_capture", "generic class: cyber-range capture with ground truth",
         "would carry timestamps, entities and scenario-level campaign labels"),
        ("operational_ir_corpus", "generic class: operational incident-response records",
         "the only class that could support TIER 3 operational validation"),
    ):
        out[did] = G.Candidate(
            did, src, V.DOCUMENTED_NOT_ACQUIRED, licence=UNK,
            provenance="no reproducible acquisition path from this environment",
            generator="", acquisition="NONE — not acquired",
            capabilities={c: UNK for c in G.ALL_CAPABILITIES},
            notes=why + ". Recorded as a research LEAD; contributes no capability "
                        "flag and supports no claim.")
    return out


def cmd_declare(args) -> int:
    from services.graph import incidents as INC
    from packages.research.assembly import invariants as INV
    from packages.research.assembly.stage1 import edges as S1

    cfg = {
        "C1_contract": INV.MAX_SPAN,
        "C1_semantics": "max(ts)-min(ts) <= CAMPAIGN_WINDOW, inclusive, on the UNION",
        "CAMPAIGN_WINDOW_days": INC.CAMPAIGN_WINDOW.days,
        "E_ACTOR_INFRA": S1.ACTOR_INFRA,
        "E_ACTOR_INFRA_applied_at": ["OP1", "OP3"],
        "E_ACTOR_INFRA_default": "OFF (opt-in, per Phase 10)",
        "UNKNOWN_ACTOR_TOKENS": sorted(S1.UNKNOWN_ACTOR_TOKENS),
        "KEY_KINDS": sorted(INC.KEY_KINDS), "MIN_EVENTS": INC.MIN_EVENTS,
        "event_selection": "whole corpus (no detector inside an assembly experiment)",
        "swept": "the CORPUS only; no rule parameter is swept",
        "duration_buckets": [b for b, _ in P.DURATION_BUCKETS],
        "actor_counts": list(P.ACTOR_COUNTS),
        "campaign_counts": list(P.CAMPAIGN_COUNTS),
    }
    man = {
        "phase": 14, "claim_level": CLAIM_LEVEL,
        "declared_at_revision": git_provenance(_REPO_ROOT)["revision"],
        "frozen_config": cfg, "frozen_config_sha256": sha256_json(cfg),
        "arms": [a.name for a in H.ARMS],
        "tracks": {"TRACK1_C1": list(G.TRACK1_REQUIRED),
                   "TRACK2_ACTOR_INFRA": list(G.TRACK2_REQUIRED)},
        "failure_classes": G.FAILURE_CLASSES,
        "no_test_time_tuning": True,
        "libraries": library_versions(),
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "phase14_selection_manifest.json").write_text(
        json.dumps(man, indent=2, default=str))
    print(f"\n  FROZEN -> {OUT/'phase14_selection_manifest.json'}")
    print(f"  config sha256 : {man['frozen_config_sha256']}")
    print(f"  swept         : {cfg['swept']}")
    print(f"  claim level   : {CLAIM_LEVEL}\n")
    return 0


def cmd_inventory(args) -> int:
    cands = candidates()
    assessments = {k: G.assess(v) for k, v in cands.items()}
    print(f"\n  {'dataset':<30}{'verification':<26}{'independent':>12}"
          f"{'TRACK1 C1':>26}{'TRACK2 actor':>26}")
    for k, a in assessments.items():
        print(f"  {k:<30}{a['candidate']['verification']:<26}"
              f"{str(a['independence'].get('independent')):>12}"
              f"{a['track1_c1']['status']:>26}{a['track2_actor_infra']['status']:>26}")

    print(f"\n  blocking capabilities per candidate:")
    for k, a in assessments.items():
        m1 = a["track1_c1"]["missing"]
        if m1:
            print(f"    {k:<30}TRACK1 missing: {m1}")
    print(f"\n  failure classes:")
    for k, a in assessments.items():
        cls = G.classify(a)
        print(f"    {k:<30}{cls}  "
              f"{'; '.join(G.FAILURE_CLASSES[c][:34] for c in cls)}")

    verdict = G.registry_verdict(assessments)
    print(f"\n  INDEPENDENT INCIDENT VALIDATION : "
          f"{verdict['independent_incident_validation']}")
    print(f"  TRACK 1 (C1) ready datasets     : {verdict['track1_c1_ready'] or 'NONE'}")
    print(f"  TRACK 2 (actor) ready datasets  : {verdict['track2_actor_infra_ready'] or 'NONE'}")
    print(f"  BASELINE-V2                     : {verdict['baseline_v2']}")

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "inventory.json").write_text(json.dumps(
        {"assessments": assessments, "verdict": verdict,
         "failure_classes": G.FAILURE_CLASSES}, indent=2, default=str))
    print(f"\n  wrote {OUT/'inventory.json'}\n")
    return 0


def cmd_populations(args) -> int:
    """TIER 0 characterisation of the two Phase 13 risks."""
    rows = {}
    print(f"\n  {CLAIM_LEVEL} — pricing the frozen rules; the corpus is swept, "
          f"never the rule\n")
    for pop in P.all_populations():
        corpus, gt = P.build(pop)
        assert corpus.provenance.tier is Tier.TIER_0_SYNTHETIC
        mal, co = set(gt.malicious_event_ids), dict(gt.campaign_of)
        entry = {"population": pop.to_dict(), "arms": {}}
        for arm in H.ARMS:
            run = H.run_arm(corpus, arm)
            camp = M.campaign(run, co, mal)
            entry["arms"][arm.name] = {
                "incidents": len(run["incidents"]),
                "campaign_recall": camp["campaign_recall"],
                "mixed_incidents": camp["mixed_incidents"],
                "pure_incidents": camp["pure_incidents"],
                "contamination": camp["cross_campaign_contamination"],
                "temporal": M.temporal(run),
                "false_separation": max(
                    0, len(run["incidents"]) - pop.ideal_incidents)
                if pop.population != "C_shared_infra" else 0,
                "under_separation": max(
                    0, pop.ideal_incidents - len(run["incidents"])),
            }
        rows[pop.spec.scenario_id] = entry

    for fam, title, param in (
        ("A_duration", "FAMILY A — campaign duration vs C1", "campaign_days"),
        ("B_multi_actor", "FAMILY B — actor count within ONE campaign", "n_actors"),
        ("C_shared_infra", "FAMILY C — separate campaigns sharing a host", "n_campaigns"),
    ):
        print(f"  {title}")
        print(f"    {param:>14}{'arm':<22}{'inc':>5}{'ideal':>7}{'recall':>8}"
              f"{'mixed':>7}{'contam':>8}{'false sep':>11}")
        for sid, e in rows.items():
            if e["population"]["population"] != fam:
                continue
            for a in ("A_current", "B_c1", "C_c1_actor_infra"):
                v = e["arms"][a]
                print(f"    {e['population']['value']:>14}{a:<22}{v['incidents']:>5}"
                      f"{e['population']['ideal_incidents']:>7}"
                      f"{v['campaign_recall']:>8.3f}{v['mixed_incidents']:>7}"
                      f"{v['contamination']:>8}{v['false_separation']:>11}")
        print()

    adj = P.adjacency_check()
    print(f"  ADJACENCY: families B and C at equal actor count")
    for n, v in adj.items():
        print(f"    n={n}: identical actor/host structure = "
              f"{v['same_actor_host_structure']}")
    print(f"    -> {list(adj.values())[0]['note']}")

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "populations.json").write_text(json.dumps(
        {"claim_level": CLAIM_LEVEL, "populations": rows, "adjacency": adj},
        indent=2, default=str))
    print(f"\n  wrote {OUT/'populations.json'}\n")
    return 0


def cmd_regress(args) -> int:
    """Phase 13 must still reproduce exactly (§S allows synthetic for regression)."""
    p13 = _REPO_ROOT / "experiments" / "phase13" / "results.json"
    if not p13.exists():
        print("  phase13 results missing")
        return 1
    prev = json.loads(p13.read_text())
    from packages.research.corpus import synthetic as SYN

    mismatches = []
    for sid, r in prev["scenarios"].items():
        corpus, gt = SYN.render(SYN.SCENARIOS[sid])
        for arm in H.ARMS:
            run = H.run_arm(corpus, arm)
            sig = sha256_json([sorted(i["member_event_ids"])
                               for i in run["incidents"]])
            if sig != r["arms"][arm.name]["incident_signature"]:
                mismatches.append(f"{sid}/{arm.name}")
    print(f"\n  Phase 13 regression: {len(prev['scenarios'])} scenarios x "
          f"{len(H.ARMS)} arms")
    print(f"  incident-signature mismatches: {len(mismatches)} {mismatches[:5]}")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "regression.json").write_text(json.dumps(
        {"scenarios": len(prev["scenarios"]), "mismatches": mismatches}, indent=2))
    print(f"  wrote {OUT/'regression.json'}\n")
    return 1 if mismatches else 0


def main() -> int:
    ap = argparse.ArgumentParser(description="SENTINEL Phase 14.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for n, fn in (("declare", cmd_declare), ("inventory", cmd_inventory),
                  ("populations", cmd_populations), ("regress", cmd_regress)):
        p = sub.add_parser(n)
        p.set_defaults(fn=fn)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
