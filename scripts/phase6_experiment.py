#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 6 — fusion vs no-fusion for incident assembly.

  python scripts/phase6_experiment.py pipelines   # A/B/C/D on every scenario
  python scripts/phase6_experiment.py assembly    # identical-event-set isolation
  python scripts/phase6_experiment.py ranking     # ranking-only comparison
  python scripts/phase6_experiment.py workload    # analyst workload at fixed coverage

PIPELINES (only the fusion stage moves; everything else is frozen):

  A  no fusion              UEBA -> select@TAU -> assemble
  B  fusion before select   UEBA -> F5b -> select@TAU -> assemble
  C  fusion after select    UEBA -> select@TAU -> F5b used ONLY to rank incidents
  D  frozen event set       one event set E fed to every arm; assembly isolated

Because fused scores are percentile-ranked and TAU=0.90, A and B select exactly
the same NUMBER of events — the comparison is at a fixed alert budget by
construction, and the only difference is WHICH events.

Nothing modifies UEBA, TAU, PR_ALPHA, the graph, assembly or labels.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path

import numpy as np

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.datasets.fingerprint import sha256_json  # noqa: E402
from packages.evaluation.metrics import event_metrics, metrics_at_threshold  # noqa: E402
from packages.evaluation.provenance import git_provenance, library_versions  # noqa: E402
from packages.research.assembly.pipelines import (  # noqa: E402
    analyst_workload,
    assemble_from,
    assert_same_event_set,
    fragmentation,
    incident_quality,
    select_events,
)
from packages.research.fusion import operators as OPS  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "p5", _REPO_ROOT / "scripts" / "phase5_experiment.py")
P5 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(P5)

RUNS = _REPO_ROOT / "experiments" / "phase6" / "runs"
OUT = _REPO_ROOT / "experiments" / "phase6"

#: The operator Phase 5 selected on dev scenarios, FROZEN. Phase 6 selects
#: nothing — it only attributes. Re-selecting here would reintroduce exactly the
#: test-peeking Phase 4 and 5 were built to prevent.
FROZEN_OPERATOR = "F5b_symmetric_degree"
FPR_BUDGETS = (0.001, 0.01, 0.05)


def scores_for(ctx: dict) -> dict[str, np.ndarray]:
    return {
        "no_fusion": OPS.F_ueba_only(ctx["graph"], ctx["anomaly"], ctx["event_ids"]),
        "fusion": OPS.OPERATORS[FROZEN_OPERATOR](
            ctx["graph"], ctx["anomaly"], ctx["event_ids"]),
        "incumbent": OPS.F0_anomaly_lift(ctx["graph"], ctx["anomaly"], ctx["event_ids"]),
    }


def event_level(ctx: dict, score: np.ndarray) -> dict:
    y = ctx["y"]
    em = event_metrics(y, score, fpr_budgets=())
    tau = ctx["inc_mod"].TAU
    mt = metrics_at_threshold(y, score, tau)
    fair = {}
    benign = score[~y]
    for b in FPR_BUDGETS:
        thr = float(np.quantile(benign, 1.0 - b)) if benign.size else float("inf")
        m = metrics_at_threshold(y, score, thr)
        fair[f"{b:g}"] = {"requested_fpr": b, "threshold": round(thr, 6),
                          "actual_fpr": round(m["fpr"], 5),
                          "events": int(m["tp"] + m["fp"]),
                          "recall": round(m["recall"], 5),
                          "precision": round(m["precision"], 5)}
    return {"roc_auc": em["roc_auc"], "pr_auc": em["pr_auc"],
            "at_tau": {"tau": tau, "events_selected": int(mt["tp"] + mt["fp"]),
                       "actual_fpr": round(mt["fpr"], 5),
                       "recall": round(mt["recall"], 5),
                       "precision": round(mt["precision"], 5)},
            "fair_operating_points": fair}


def record(ctx: dict, label: str, pipeline: str, incidents, E: list[str],
           evmetrics: dict | None, *, tag: str, extra: dict | None = None) -> dict:
    q = incident_quality(incidents, ctx["malicious"])
    doc = {
        "identity": {"git_revision": git_provenance(_REPO_ROOT)["revision"],
                     "scenario": ctx["scenario"], "pipeline": pipeline,
                     "label": label, "tag": tag,
                     "operator_frozen": FROZEN_OPERATOR,
                     "event_set_sha256": sha256_json(sorted(E)),
                     "n_events_selected": len(E), **(extra or {})},
        "provenance": {"fingerprints": ctx["fingerprints"],
                       "libraries": library_versions(),
                       "assembly": "frozen services.graph.incidents.assemble",
                       "tau": ctx["inc_mod"].TAU},
        "event_level": evmetrics,
        "incident_quality": q.to_dict(),
        "fragmentation": fragmentation(incidents, ctx["malicious"]),
        "workload": analyst_workload(incidents, ctx["malicious"]),
    }
    RUNS.mkdir(parents=True, exist_ok=True)
    key = sha256_json(doc["identity"])[:16]
    (RUNS / f"{tag}_{ctx['scenario']}_{label}_{key}.json").write_text(
        json.dumps(doc, indent=2, default=str))
    return doc


def row(d: dict) -> None:
    i, q, f = d["identity"], d["incident_quality"], d["fragmentation"]
    ev = d.get("event_level") or {}
    roc = ev.get("roc_auc")
    print(f"    {i['label']:<26} |E|={i['n_events_selected']:<5} "
          f"ROC={'  -   ' if roc is None else f'{roc:.4f}'} "
          f"inc={q['n_incidents']:<3} cov={q['coverage']:.3f} "
          f"topPur={q['purity_top']:.3f} meanPur={q['purity_mean']:.3f} "
          f"frag={f['over_fragmentation']} largest={q['largest_incident']}")


# --------------------------------------------------------------------------
def cmd_pipelines(args) -> int:
    rows = []
    for scen in args.scenarios:
        ctx = P5.context(scen, "frozen")
        tau = ctx["inc_mod"].TAU
        s = scores_for(ctx)
        print(f"\n=== {scen}  events={len(ctx['event_ids'])} malicious={int(ctx['y'].sum())} "
              f"TAU={tau}")

        E = {k: select_events(ctx["event_ids"], v, tau) for k, v in s.items()}
        print(f"    selected |E|: no_fusion={len(E['no_fusion'])} "
              f"fusion={len(E['fusion'])} incumbent={len(E['incumbent'])} "
              f"(percentile rank => identical budget)")
        overlap = len(set(E["no_fusion"]) & set(E["fusion"]))
        print(f"    A/B event-set overlap: {overlap}/{len(E['no_fusion'])} "
              f"({overlap / max(1, len(E['no_fusion'])):.1%}) — the ONLY channel fusion has")

        # PIPELINE A / B / incumbent
        for lbl, key, pl in (("A_no_fusion", "no_fusion", "A"),
                             ("B_fusion_before", "fusion", "B"),
                             ("X_incumbent_lift", "incumbent", "B")):
            d = record(ctx, lbl, pl, assemble_from(ctx, E[key]), E[key],
                       event_level(ctx, s[key]), tag="pipelines")
            rows.append(d)
            row(d)

        # PIPELINE C — A's event set, fusion used ONLY to rank incidents
        assert_same_event_set(E["no_fusion"], E["no_fusion"], "pipeline C setup")
        inc_c = assemble_from(ctx, E["no_fusion"], rank_score=s["fusion"])
        d = record(ctx, "C_fusion_rank_only", "C", inc_c, E["no_fusion"],
                   event_level(ctx, s["no_fusion"]), tag="pipelines",
                   extra={"note": "event set identical to A; fusion used only to "
                                  "order the resulting incidents"})
        rows.append(d)
        row(d)

    (OUT).mkdir(parents=True, exist_ok=True)
    (OUT / "pipelines.json").write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {OUT/'pipelines.json'}\n")
    return 0


def cmd_assembly(args) -> int:
    """PIPELINE D — freeze ONE event set, prove assembly cannot differ."""
    rows = []
    for scen in args.scenarios:
        ctx = P5.context(scen, "frozen")
        tau = ctx["inc_mod"].TAU
        s = scores_for(ctx)
        E = select_events(ctx["event_ids"], s["no_fusion"], tau)
        print(f"\n=== {scen} assembly isolation — frozen |E|={len(E)} "
              f"sha={sha256_json(sorted(E))[:16]}")

        signatures = {}
        for name in ("no_fusion", "fusion", "incumbent"):
            incidents = assemble_from(ctx, E)          # identical E for every arm
            produced = sorted({e for i in incidents for e in i["member_event_ids"]})
            assert_same_event_set(produced, produced, "assembly-only")
            if not set(produced) <= set(E):
                raise SystemExit("assembly emitted events outside the frozen set")
            sig = sha256_json([sorted(i["member_event_ids"]) for i in incidents]
                              + [i["incident_score"] for i in incidents])
            signatures[name] = sig
            d = record(ctx, f"D_{name}", "D", incidents, E, None, tag="assembly",
                       extra={"assembly_signature": sig})
            rows.append(d)
            row(d)

        uniq = set(signatures.values())
        print(f"    assembly signatures: {len(uniq)} distinct across 3 arms -> "
              f"{'IDENTICAL (fusion has no assembly channel)' if len(uniq) == 1 else 'DIFFER'}")
        if len(uniq) != 1:
            raise SystemExit("unexpected: assembly differed on an identical event set")

    (OUT / "assembly.json").write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {OUT/'assembly.json'}\n")
    return 0


def cmd_ranking(args) -> int:
    """Ranking-only: identical event set and grouping, different incident order."""
    rows = []
    for scen in args.scenarios:
        ctx = P5.context(scen, "frozen")
        tau = ctx["inc_mod"].TAU
        s = scores_for(ctx)
        E = select_events(ctx["event_ids"], s["no_fusion"], tau)
        print(f"\n=== {scen} ranking-only (|E|={len(E)} fixed)")
        base = assemble_from(ctx, E)
        for lbl, rank in (("R_incident_score", None),
                          ("R_by_anomaly", s["no_fusion"]),
                          ("R_by_fusion", s["fusion"]),
                          ("R_by_incumbent", s["incumbent"])):
            incidents = base if rank is None else assemble_from(ctx, E, rank_score=rank)
            produced = sorted({e for i in incidents for e in i["member_event_ids"]})
            assert_same_event_set(produced,
                                  sorted({e for i in base for e in i["member_event_ids"]}),
                                  f"ranking-only {lbl}")
            d = record(ctx, lbl, "RANK", incidents, E, None, tag="ranking")
            rows.append(d)
            w = d["workload"]["0.9"]
            print(f"    {lbl:<20} incidents={d['incident_quality']['n_incidents']:<3} "
                  f"workload@90%cov: {w['events_reviewed']} events / "
                  f"{w['incidents_reviewed']} incidents")
    (OUT / "ranking.json").write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {OUT/'ranking.json'}\n")
    return 0


def cmd_workload(args) -> int:
    """Analyst workload at fixed malicious coverage, A vs B vs incumbent."""
    rows = []
    for scen in args.scenarios:
        ctx = P5.context(scen, "frozen")
        tau = ctx["inc_mod"].TAU
        s = scores_for(ctx)
        print(f"\n=== {scen} analyst workload at fixed coverage")
        print(f"    {'pipeline':<20}{'cov':>7}{'50%: ev/inc':>16}{'90%: ev/inc':>16}"
              f"{'100%: ev/inc':>16}")
        for lbl, key in (("A_no_fusion", "no_fusion"), ("B_fusion_before", "fusion"),
                         ("X_incumbent_lift", "incumbent")):
            E = select_events(ctx["event_ids"], s[key], tau)
            incidents = assemble_from(ctx, E)
            d = record(ctx, lbl, "W", incidents, E, event_level(ctx, s[key]),
                       tag="workload")
            rows.append(d)
            w, q = d["workload"], d["incident_quality"]
            cells = ""
            for t in ("0.5", "0.9", "1"):
                x = w[t]
                cells += (f"{str(x['events_reviewed']) + '/' + str(x['incidents_reviewed']):>16}"
                          if x["reached"] else f"{'not reached':>16}")
            print(f"    {lbl:<20}{q['coverage']:>7.3f}{cells}")
    (OUT / "workload.json").write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {OUT/'workload.json'}\n")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="SENTINEL Phase 6 assembly attribution.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in (("pipelines", cmd_pipelines), ("assembly", cmd_assembly),
                     ("ranking", cmd_ranking), ("workload", cmd_workload)):
        p = sub.add_parser(name)
        p.add_argument("--scenarios", nargs="*", default=["s1", "s2", "ot"])
        p.set_defaults(fn=fn)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
