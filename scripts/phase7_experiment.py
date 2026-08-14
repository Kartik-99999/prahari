#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 7 — weak-signal recovery + multi-campaign attribution.

  python scripts/phase7_experiment.py declare     # write the selection manifest FIRST
  python scripts/phase7_experiment.py weak        # EXPERIMENT 1 (TABLES 1-4)
  python scripts/phase7_experiment.py compose     # build the multi-campaign scenarios
  python scripts/phase7_experiment.py multi       # EXPERIMENT 2 (TABLES 5-8, 10)
  python scripts/phase7_experiment.py mask        # TABLE 9 partial observation
  python scripts/phase7_experiment.py forensics   # TABLE 12 why campaigns merge

Every threshold, bucket edge, composition and masking policy is DECLARED in
`declare` before any test evaluation, and persisted to
experiments/phase7/phase7_selection_manifest.json. Phase 7 selects nothing from
results: the fusion operator is the one Phase 5 froze.

Nothing modifies UEBA, TAU, PR_ALPHA, graph construction, incident assembly or
baseline_v1.yaml.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import numpy as np

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.datasets.fingerprint import sha256_file, sha256_json  # noqa: E402
from packages.evaluation.provenance import git_provenance, library_versions  # noqa: E402
from packages.research.assembly.pipelines import (  # noqa: E402
    analyst_workload,
    assemble_from,
    fragmentation,
    incident_quality,
    select_events,
)
from packages.research.fusion import operators as OPS  # noqa: E402
from packages.research.graph import corrupt as C  # noqa: E402
from packages.research.multicampaign import compose as MC  # noqa: E402
from packages.research.multicampaign import merge_forensics as MF  # noqa: E402
from packages.research.weak_signal import analysis as WS  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "p5", _REPO_ROOT / "scripts" / "phase5_experiment.py")
P5 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(P5)

RUNS = _REPO_ROOT / "experiments" / "phase7" / "runs"
OUT = _REPO_ROOT / "experiments" / "phase7"
DATA = Path(os.getenv("PRAHARI_DATA_ROOT", "/Users/kartikbhardwaj/prahari/data"))

#: Frozen by Phase 5. Phase 7 does not select an operator.
FROZEN_OPERATOR = "F5b_symmetric_degree"
MASK_FRACTIONS = (0.05, 0.10, 0.25, 0.50)
MASK_SEEDS = (42, 1, 7, 13, 2024)
COVERAGE_TARGETS = (0.5, 0.7, 0.8, 0.9)

#: Declared compositions. `s1` and `s2` inhabit the SAME network (scenario2.yaml
#: is a strict superset of scenario.yaml), which is what makes composition valid.
COMPOSITIONS = [
    MC.CompositionSpec(
        composition_id="MC1_separated_same_generator",
        description="Two insider campaigns, temporally separated by 45 days",
        background_from="s2_a", expected_ground_truth_incidents=2,
        rationale="same generator, different seeds -> both campaigns share the "
                  "user data.analyst AND host WS05 (attack entities are module "
                  "constants); the 45-day offset exceeds the 30-day campaign "
                  "merge window, so assembly SHOULD keep them apart",
        campaigns=[MC.CampaignSpec("s2_a", "s2", 77, "A", 0.0),
                   MC.CampaignSpec("s2_b", "s2", 4242, "B", 45.0)]),
    MC.CompositionSpec(
        composition_id="MC2_overlapping_same_generator",
        description="Two insider campaigns overlapping in time",
        background_from="s2_a", expected_ground_truth_incidents=2,
        rationale="same entities, same window -> the hardest separation case; "
                  "assembly is EXPECTED to merge them, which is the point",
        campaigns=[MC.CampaignSpec("s2_a", "s2", 77, "A", 0.0),
                   MC.CampaignSpec("s2_b", "s2", 4242, "B", 0.0)]),
    MC.CompositionSpec(
        composition_id="MC3_shared_host_not_user_overlapping",
        description="APT + insider: shared host DB-EXAMS, NO shared user, overlapping",
        background_from="s2_a", expected_ground_truth_incidents=2,
        rationale="measured overlap: s1 users {admin.it, exam.clerk} hosts "
                  "{DB-EXAMS, DC01, WS03}; s2 user {data.analyst} hosts "
                  "{DB-EXAMS, FILESVR, WS05}. DB-EXAMS is a KEY_KIND merge "
                  "entity, so this tests cross-campaign merging via a shared host",
        campaigns=[MC.CampaignSpec("s1_a", "s1", 42, "A", 0.0),
                   MC.CampaignSpec("s2_a", "s2", 77, "B", 0.0)]),
    MC.CompositionSpec(
        composition_id="MC4_shared_host_not_user_separated",
        description="APT + insider separated by 45 days (shared host only)",
        background_from="s2_a", expected_ground_truth_incidents=2,
        rationale="same entity relationship as MC3 but outside the 30-day merge "
                  "window, isolating TIME from ENTITY as the merge cause",
        campaigns=[MC.CampaignSpec("s1_a", "s1", 42, "A", 0.0),
                   MC.CampaignSpec("s2_a", "s2", 77, "B", 45.0)]),
]

#: Required by the brief but NOT constructible — reported, never faked.
UNAVAILABLE = {
    "MULTI_CAMPAIGN_SHARED_USER_NOT_HOST": (
        "No pair of available campaigns shares a user: the attack identities are "
        "module constants (scenario2.INSIDER='data.analyst', INSIDER_WS='WS05'; "
        "s1's APT uses admin.it/exam.clerk). Constructing it would require "
        "modifying the generator or rewriting actor.user in events — both "
        "forbidden. Measured overlap: shared hosts {DB-EXAMS}, shared users {}."),
    "MULTI_CAMPAIGN_OT_UNAVAILABLE": (
        "The OT generator emits one fixed campaign (a single compromised "
        "engineering account) and exposes no second campaign template. Composing "
        "two OT runs would duplicate the identical attack on the identical "
        "entities, which is a replay rather than two campaigns. Not fabricated."),
}

SOURCES = {
    "s1_a": (DATA / "events.jsonl", DATA / "ground_truth.json"),
    "s2_a": (DATA / "scenario2" / "events.jsonl", DATA / "scenario2" / "ground_truth.json"),
    "s2_b": (DATA / "s2_dev4242" / "events.jsonl", DATA / "s2_dev4242" / "ground_truth.json"),
}


# --------------------------------------------------------------------------
def cmd_declare(args) -> int:
    """Persist every choice BEFORE any test evaluation (§S)."""
    man = {
        "phase": 7,
        "declared_at_revision": git_provenance(_REPO_ROOT)["revision"],
        "frozen_operator": FROZEN_OPERATOR,
        "operator_source": "selected in Phase 5 on independent dev scenarios; "
                           "Phase 7 selects nothing",
        "weak_signal_buckets": [{"name": n, "lo": lo, "hi": hi} for n, lo, hi in WS.BUCKETS],
        "weak_signal_definitions": WS.WEAK_DEFINITIONS,
        "bucket_basis": "RAW UEBA anomaly percentile only — never the fused score",
        "coverage_targets": list(COVERAGE_TARGETS),
        "mask_fractions": list(MASK_FRACTIONS),
        "mask_seeds": list(MASK_SEEDS),
        "mask_mechanism": "uniform random over ALL events, label-independent",
        "compositions": [c.to_dict() for c in COMPOSITIONS],
        "unavailable": UNAVAILABLE,
        "topology_controls": ["real", "random", "degree_preserving"],
        "no_test_label_selection": True,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    p = OUT / "phase7_selection_manifest.json"
    p.write_text(json.dumps(man, indent=2, default=str))
    print(f"\n  DECLARED before any evaluation -> {p}")
    print(f"  operator (frozen from Phase 5): {FROZEN_OPERATOR}")
    print(f"  weak-signal buckets: {[b[0] for b in WS.BUCKETS]}")
    print(f"  weak definitions   : {WS.WEAK_DEFINITIONS}")
    print(f"  compositions       : {[c.composition_id for c in COMPOSITIONS]}")
    for k, v in UNAVAILABLE.items():
        print(f"  {k}: {v[:88]}...")
    print()
    return 0


def scores(ctx: dict) -> dict[str, np.ndarray]:
    g, a, ids = ctx["graph"], ctx["anomaly"], ctx["event_ids"]
    return {"no_fusion": OPS.F_ueba_only(g, a, ids),
            "fusion": OPS.OPERATORS[FROZEN_OPERATOR](g, a, ids)}


def cmd_weak(args) -> int:
    """EXPERIMENT 1 — direct weak-signal recovery (TABLES 1-4)."""
    out = {}
    for scen in args.scenarios:
        ctx = P5.context(scen, "frozen")
        tau = ctx["inc_mod"].TAU
        s = scores(ctx)
        Ea = set(select_events(ctx["event_ids"], s["no_fusion"], tau))
        Eb = set(select_events(ctx["event_ids"], s["fusion"], tau))
        y, anom, ids = ctx["y"], ctx["anomaly"], ctx["event_ids"]

        buckets = WS.recovery_by_bucket(ids, y, anom, Ea, Eb)
        summary = WS.weak_signal_summary(ids, y, anom, Ea, Eb)
        gl = WS.gain_loss_events(ids, y, anom, s["fusion"], Ea, Eb,
                                 ctx["graph"], ctx["malicious"])
        mc_a = WS.matched_coverage(ids, y, s["no_fusion"], COVERAGE_TARGETS)
        mc_b = WS.matched_coverage(ids, y, s["fusion"], COVERAGE_TARGETS)
        marg = WS.marginal_cost(mc_a, mc_b)

        out[scen] = {"buckets": buckets, "weak_summary": summary, "gain_loss": gl,
                     "matched_coverage": {"no_fusion": mc_a, "fusion": mc_b},
                     "marginal_cost": marg,
                     "fingerprints": ctx["fingerprints"],
                     "selected": {"no_fusion": len(Ea), "fusion": len(Eb)}}

        print(f"\n=== {scen}  |E|={len(Ea)} (both arms)  malicious={int(y.sum())}")
        print(f"    {'raw bucket':<14}{'events':>8}{'mal':>6}{'det A':>7}{'det B':>7}"
              f"{'recovered':>11}{'lost':>6}{'benign+':>9}")
        for b in buckets:
            print(f"    {b['bucket']:<14}{b['events']:>8}{b['malicious']:>6}"
                  f"{b['detected_no_fusion']:>7}{b['detected_fusion']:>7}"
                  f"{b['recovered_by_fusion']:>11}{b['lost_by_fusion']:>6}"
                  f"{b['benign_added_by_fusion']:>9}")
        print(f"    weak-signal net recovery: "
              + " | ".join(f"{k.split('_below_')[0]}: {v['recovered']}+/{v['lost']}-"
                           for k, v in summary.items()))
        print(f"    gain/loss: malicious +{gl['malicious_gained']} "
              f"-{gl['malicious_lost']} (net {gl['net_malicious']:+d}), "
              f"benign +{gl['benign_gained']} -{gl['benign_lost']}")

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "weak_signal.json").write_text(json.dumps(out, indent=2, default=str))
    print(f"\n  wrote {OUT/'weak_signal.json'}\n")
    return 0


def cmd_compose(args) -> int:
    """Build the declared multi-campaign scenarios and score them with the FROZEN pipeline."""
    made = {}
    for spec in COMPOSITIONS:
        srcs = {c.name: SOURCES[c.name] for c in spec.campaigns}
        srcs[spec.background_from] = SOURCES[spec.background_from]
        res = MC.compose(spec, srcs)
        d = DATA / f"mc_{spec.composition_id}"
        paths = MC.write_composition(res, d)
        gt = res["ground_truth"]
        print(f"\n=== {spec.composition_id}")
        print(f"    {spec.description}")
        print(f"    events={gt['total_events']} malicious={gt['malicious_count']} "
              f"benign={gt['benign_count']} campaigns={list(gt['campaigns'])}")
        for role, c in gt["campaigns"].items():
            print(f"      {role}: {c['name']} seed={c['seed']} "
                  f"offset={c['offset_days']}d events={c['malicious_events']}")

        # FROZEN feature + score pipeline, scenario2.yaml host map (valid superset)
        env = {**os.environ,
               "PRAHARI_SCENARIO_YAML": str(_REPO_ROOT / "packages/scenario/scenario2.yaml")}
        py = sys.executable
        subprocess.run([py, "-m", "services.ueba.features", "--events", str(paths["events"]),
                        "--out", str(d / "ueba_features.csv")],
                       cwd=_REPO_ROOT, env=env, check=True, capture_output=True)
        subprocess.run([py, "-m", "services.ueba.score", "--features", str(d / "ueba_features.csv"),
                        "--out", str(d / "ueba_scores.csv"), "--no-write"],
                       cwd=_REPO_ROOT, env=env, check=True, capture_output=True)
        made[spec.composition_id] = {
            "dir": str(d), "spec": spec.to_dict(),
            "events_sha256": sha256_file(paths["events"]),
            "gt_sha256": sha256_file(paths["ground_truth"]),
            "totals": {k: gt[k] for k in ("total_events", "malicious_count", "benign_count")},
        }
        print(f"    scored -> {d}/ueba_scores.csv")

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "compositions.json").write_text(json.dumps(made, indent=2, default=str))
    print(f"\n  wrote {OUT/'compositions.json'}")
    for k, v in UNAVAILABLE.items():
        print(f"  {k}")
    print()
    return 0


def mc_context(comp_id: str) -> dict:
    """Load a composed scenario through the FROZEN graph/assembly stack."""
    d = DATA / f"mc_{comp_id}"
    P5.FROZEN_DIR["mc"] = d
    P5.YAML["mc"] = _REPO_ROOT / "packages" / "scenario" / "scenario2.yaml"
    ctx = P5.context("mc", "frozen")
    gt = json.loads((d / "ground_truth.json").read_text())
    ctx["campaign_of"] = {e["event_id"]: e["campaign_id"] for e in gt["events"]}
    ctx["composition"] = gt["composition"]
    return ctx



def _rescale_to_set(ids, score, event_set, tau):
    """Monotone remap of `score` so exactly `event_set` lands at/above TAU.

    Preserves the arm's own RANKING inside and outside the set, so the two arms
    hand assembly genuinely different score values over an identical membership.
    """
    ids = list(ids)
    want = np.isin(np.array(ids), list(event_set))
    r = np.argsort(np.argsort(score)).astype(float)
    out = np.empty(len(ids), dtype=float)
    n_in = int(want.sum())
    if n_in:
        ri = np.argsort(np.argsort(r[want])).astype(float)
        out[want] = tau + (1.0 - tau) * (ri + 1.0) / n_in
    n_out = int((~want).sum())
    if n_out:
        ro = np.argsort(np.argsort(r[~want])).astype(float)
        out[~want] = tau * ro / max(1, n_out)
    return out


def _assemble_with_column(ctx, column):
    """Frozen assembly driven by a REAL score column (not the synthetic 1/0)."""
    df = ctx["df"].copy()
    df["fused_score"] = column
    inc = ctx["inc_mod"]
    sel = set(df.loc[df["fused_score"] >= inc.TAU, "event_id"])
    return inc.assemble(df, ctx["entities"], ctx["nx"], events=sel)


def _record(ctx, comp_id, label, topology, incidents, E, extra=None) -> dict:
    q = incident_quality(incidents, ctx["malicious"])
    doc = {
        "identity": {"git_revision": git_provenance(_REPO_ROOT)["revision"],
                     "composition": comp_id, "label": label, "topology": topology,
                     "operator_frozen": FROZEN_OPERATOR,
                     "event_set_sha256": sha256_json(sorted(E)),
                     "n_events_selected": len(E), **(extra or {})},
        "provenance": {"fingerprints": ctx["fingerprints"],
                       "libraries": library_versions(),
                       "assembly": "frozen services.graph.incidents.assemble"},
        "incident_quality": q.to_dict(),
        "fragmentation": fragmentation(incidents, ctx["malicious"]),
        "campaign_metrics": MC.campaign_metrics(incidents, ctx["campaign_of"]),
        "workload": analyst_workload(incidents, ctx["malicious"]),
    }
    RUNS.mkdir(parents=True, exist_ok=True)
    (RUNS / f"{comp_id}_{label}_{topology}_{sha256_json(doc['identity'])[:12]}.json"
     ).write_text(json.dumps(doc, indent=2, default=str))
    return doc


def _mc_row(d: dict) -> None:
    i, q, cm = d["identity"], d["incident_quality"], d["campaign_metrics"]
    per = "  ".join(f"{c}:{v['recovered']}/{v['events']}(f{v['fragmentation']})"
                    for c, v in cm["per_campaign"].items())
    print(f"    {i['label']:<14}{i['topology']:<18} inc={q['n_incidents']:<3} "
          f"cov={q['coverage']:.3f} pur={q['purity_top']:.3f} "
          f"merged={cm['merged_incidents']} sep={cm['campaign_separation_rate']:.2f} "
          f"contam={cm['contamination_benign_events']:<5} {per}")


def cmd_multi(args) -> int:
    """EXPERIMENT 2 — multi-campaign fusion vs no-fusion (TABLES 5-8, 10)."""
    rows = []
    for spec in COMPOSITIONS:
        cid = spec.composition_id
        if not (DATA / f"mc_{cid}" / "ueba_scores.csv").exists():
            print(f"\n=== {cid}: not composed yet — run `compose` first")
            continue
        ctx = mc_context(cid)
        tau = ctx["inc_mod"].TAU
        s = scores(ctx)
        print(f"\n=== {cid}  events={len(ctx['event_ids'])} "
              f"malicious={int(ctx['y'].sum())} campaigns="
              f"{sorted(set(ctx['campaign_of'].values()))}")

        Es = {}
        for lbl, key in (("A_no_fusion", "no_fusion"), ("B_fusion", "fusion")):
            E = select_events(ctx["event_ids"], s[key], tau)
            Es[lbl] = E
            d = _record(ctx, cid, lbl, "real", assemble_from(ctx, E), E)
            rows.append(d)
            _mc_row(d)

        # ASSEMBLY-ONLY REGRESSION (Phase 6 control, section M).
        # Hold the event set FIXED and give assembly each arm's REAL score
        # column, so the only thing that varies is the score VALUES. If fusion
        # had any assembly channel beyond membership, the incidents would differ.
        E = Es["A_no_fusion"]
        sig, cols = set(), {}
        for lbl, key in (("A_no_fusion", "no_fusion"), ("B_fusion", "fusion")):
            col = _rescale_to_set(ctx["event_ids"], s[key], E, tau)
            cols[lbl] = col
            incs = _assemble_with_column(ctx, col)
            got = {e for i in incs for e in i["member_event_ids"]}
            if not got <= set(E):
                raise SystemExit(f"{lbl}: rescaling changed the selected event set")
            sig.add(sha256_json([sorted(i["member_event_ids"]) for i in incs]
                                + [i["incident_score"] for i in incs]))
        spearman = float(np.corrcoef(
            np.argsort(np.argsort(cols["A_no_fusion"])),
            np.argsort(np.argsort(cols["B_fusion"])))[0, 1])
        print(f"    assembly-only regression: score columns differ "
              f"(rank corr {spearman:.3f}) -> {len(sig)} distinct incident "
              f"signature(s) -> "
              f"{'IDENTICAL (no assembly channel)' if len(sig) == 1 else 'DIFFER'}")
        if len(sig) != 1:
            raise SystemExit("regression: fusion changed assembly on an identical event set")

        # TOPOLOGY CONTROLS (section Q) for the fusion arm
        for tname, seed in (("random", 42), ("degree_preserving", 42)):
            gv = (C.random_rewire(ctx["graph"], seed=seed) if tname == "random"
                  else C.degree_preserving_rewire(ctx["graph"], seed=seed))
            fs = OPS.OPERATORS[FROZEN_OPERATOR](gv, ctx["anomaly"], ctx["event_ids"])
            Ec = select_events(ctx["event_ids"], fs, tau)
            d = _record(ctx, cid, "B_fusion", tname, assemble_from(ctx, Ec), Ec,
                        extra={"control_seed": seed})
            rows.append(d)
            _mc_row(d)

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "multicampaign.json").write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {OUT/'multicampaign.json'}\n")
    return 0


def cmd_mask(args) -> int:
    """TABLE 9 — partial observation. Label-independent masking, 5 seeds."""
    rows = []
    for spec in COMPOSITIONS:
        cid = spec.composition_id
        if not (DATA / f"mc_{cid}" / "ueba_scores.csv").exists():
            continue
        ctx = mc_context(cid)
        tau = ctx["inc_mod"].TAU
        print(f"\n=== {cid} partial observation")
        print(f"    {'mask':>6}{'arm':>14}{'coverage':>18}{'campaign recall':>20}"
              f"{'merged':>9}{'contam':>9}")
        for frac in MASK_FRACTIONS:
            for lbl, key in (("A_no_fusion", "no_fusion"), ("B_fusion", "fusion")):
                covs, crs, mrg, ctm = [], [], [], []
                for seed in MASK_SEEDS:
                    hidden = MC.mask_events(ctx["event_ids"], frac, seed)
                    visible = np.array([e not in hidden for e in ctx["event_ids"]])
                    fn = (OPS.OPERATORS[FROZEN_OPERATOR] if key == "fusion"
                          else OPS.F_ueba_only)
                    sc = fn(ctx["graph"], ctx["anomaly"], ctx["event_ids"])
                    # a hidden event cannot alert; the budget stays the same
                    # FRACTION of the VISIBLE stream
                    vis_scores = sc[visible]
                    thr = float(np.quantile(vis_scores, tau)) if vis_scores.size else 1.0
                    E = [e for e, v, k in zip(ctx["event_ids"], sc, visible)
                         if k and v >= thr]
                    incs = assemble_from(ctx, E)
                    q = incident_quality(incs, ctx["malicious"])
                    cm = MC.campaign_metrics(incs, ctx["campaign_of"])
                    covs.append(q.coverage)
                    crs.append(cm["campaign_recall"])
                    mrg.append(cm["merged_incidents"])
                    ctm.append(cm["contamination_benign_events"])
                    rows.append({"composition": cid, "mask_fraction": frac, "seed": seed,
                                 "arm": lbl, "coverage": q.coverage,
                                 "campaign_recall": cm["campaign_recall"],
                                 "merged_incidents": cm["merged_incidents"],
                                 "contamination": cm["contamination_benign_events"],
                                 "n_selected": len(E)})
                print(f"    {frac:>6.2f}{lbl:>14}"
                      f"{np.mean(covs):>12.3f}±{np.std(covs):.3f}"
                      f"{np.mean(crs):>14.3f}±{np.std(crs):.3f}"
                      f"{np.mean(mrg):>9.1f}{np.mean(ctm):>9.0f}")
    (OUT / "masking.json").write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {OUT/'masking.json'}\n")
    return 0



def cmd_forensics(args) -> int:
    """WHY campaigns merge — reconstructs assembly's two merge stages (TABLE 12).

    Reported separately from the outcome tables because "the campaigns merged"
    and "a single benign false positive bridged them" are very different facts
    about the system, and only the second one names something fixable.
    """
    out = {}
    for spec in COMPOSITIONS:
        cid = spec.composition_id
        if not (DATA / f"mc_{cid}" / "ueba_scores.csv").exists():
            continue
        ctx = mc_context(cid)
        inc = ctx["inc_mod"]
        tau = inc.TAU
        s = scores(ctx)
        ts = dict(zip(ctx["df"]["event_id"], ctx["df"]["ts_dt"]))
        co = ctx["campaign_of"]
        print(f"\n=== {cid}")
        true_span = {}
        for c in sorted(set(co.values())):
            t = [ts[e] for e, v in co.items() if v == c]
            true_span[c] = {"lo": str(min(t)), "hi": str(max(t))}
            print(f"    campaign {c} true span {min(t)} .. {max(t)}")
        out[cid] = {"campaign_true_span": true_span,
                    "campaign_window_days": inc.CAMPAIGN_WINDOW.days,
                    "key_kinds": sorted(inc.KEY_KINDS), "arms": {}}
        for lbl, key in (("A_no_fusion", "no_fusion"), ("B_fusion", "fusion")):
            E = set(select_events(ctx["event_ids"], s[key], tau))
            meta = MF.component_meta(E, ctx["nx"], ctx["entities"], ts, co,
                                     inc.KEY_KINDS)
            g = MF.meta_graph(meta, inc._interval_gap, inc.CAMPAIGN_WINDOW)
            ex = MF.explain_merges(meta, g)
            ex["n_stage1_components"] = len(meta)
            out[cid]["arms"][lbl] = ex
            print(f"    {lbl}: {len(meta)} stage-1 components, "
                  f"{ex['n_merged_incidents']} cross-campaign merge(s)")
            for m in ex["merged"]:
                print(f"      {'+'.join(m['campaigns'])}: {m['n_components']} comps "
                      f"({m['n_benign_only_components']} benign-only, "
                      f"{m['n_stage1_mixed_components']} stage-1 mixed)")
                if m["stage1_mixed"]:
                    print("        STAGE-1 MIXED: one similarity component already "
                          "holds both campaigns; the window is never consulted")
                for pth in m["paths"]:
                    kind = {
                        "direct": "DIRECT — campaigns genuinely within the window",
                        "bridged_by_benign":
                            f"BRIDGED by {pth['bridge_components']} BENIGN-ONLY "
                            f"component(s), smallest = "
                            f"{pth['smallest_bridge_events']} event(s)",
                        "chained_via_campaign_components":
                            "CHAINED through the campaigns' own components — "
                            "every hop satisfied the window",
                    }[pth["mechanism"]]
                    print(f"        {'->'.join(pth['between'])} "
                          f"path_len={pth['path_length']}: {kind}")
            if ex["n_merged_incidents"]:
                print(f"      -> {ex['interpretation']}")

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "merge_forensics.json").write_text(json.dumps(out, indent=2, default=str))
    print(f"\n  wrote {OUT/'merge_forensics.json'}\n")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="SENTINEL Phase 7.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("declare")
    p.set_defaults(fn=cmd_declare)
    p = sub.add_parser("weak")
    p.add_argument("--scenarios", nargs="*", default=["s1", "s2", "ot"])
    p.set_defaults(fn=cmd_weak)
    p = sub.add_parser("compose")
    p.set_defaults(fn=cmd_compose)
    p = sub.add_parser("multi")
    p.set_defaults(fn=cmd_multi)
    p = sub.add_parser("mask")
    p.set_defaults(fn=cmd_mask)
    p = sub.add_parser("forensics")
    p.set_defaults(fn=cmd_forensics)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
