#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 5 — cross-scenario fusion attribution.

  python scripts/phase5_experiment.py matrix              # operator matrix, frozen scenarios
  python scripts/phase5_experiment.py select              # MODE A + MODE B selection
  python scripts/phase5_experiment.py controls            # real vs random vs degree-preserving
  python scripts/phase5_experiment.py analysis            # degree strata + score distributions
  python scripts/phase5_experiment.py relations           # relation ablation for the global operator

FROZEN: UEBA features and scores, graph construction, TAU, PR_ALPHA, incident
assembly and scoring, labels. The ONLY thing that changes is the fusion operator.
`assert_frozen_inputs` proves it: every arm in a scenario must share one graph
fingerprint and one anomaly-score hash, or the run aborts.

SELECTION (§M/§N): operators are chosen on INDEPENDENT dev scenarios generated
from the frozen generators (seeds 4242/777/31337), never on the frozen test
scenarios, which are evaluated once after the operator is frozen.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

import numpy as np

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.datasets.fingerprint import sha256_file, sha256_json  # noqa: E402
from packages.evaluation.metrics import (  # noqa: E402
    brier_score,
    event_metrics,
    expected_calibration_error,
    incident_metrics,
    metrics_at_threshold,
    weak_signal_recovery,
)
from packages.evaluation.provenance import git_provenance, library_versions  # noqa: E402
from packages.research.fusion import operators as OPS  # noqa: E402
from packages.research.graph import corrupt as C  # noqa: E402
from packages.research.graph.contract import (  # noqa: E402
    GraphEdge,
    GraphNode,
    GraphSnapshot,
    assert_topology_clean,
    fingerprint_graph,
)

RUNS = _REPO_ROOT / "experiments" / "phase5" / "runs"
OUT = _REPO_ROOT / "experiments" / "phase5"
FPR_BUDGETS = (0.001, 0.01, 0.05)
DEV_SEEDS = (4242, 777, 31337)
DATA = Path(os.getenv("PRAHARI_DATA_ROOT", "/Users/kartikbhardwaj/prahari/data"))

YAML = {
    "s1": _REPO_ROOT / "packages" / "scenario" / "scenario.yaml",
    "s2": _REPO_ROOT / "packages" / "scenario" / "scenario2.yaml",
    "ot": _REPO_ROOT / "packages" / "scenario" / "ot_scenario.yaml",
}
FROZEN_DIR = {"s1": DATA, "s2": DATA / "scenario2", "ot": DATA / "ot"}


class FrozenInputViolation(RuntimeError):
    """Raised when two fusion arms did not receive identical inputs."""


def scenario_paths(scen: str, variant: str) -> dict:
    d = FROZEN_DIR[scen] if variant == "frozen" else DATA / f"{scen}_dev{variant}"
    return {"events": d / "events.jsonl", "scores": d / "ueba_scores.csv",
            "features": d / "ueba_features.csv", "gt": d / "ground_truth.json"}


def context(scen: str, variant: str = "frozen") -> dict:
    """Load a scenario and build its FROZEN fusion graph exactly once."""
    os.environ["PRAHARI_SCENARIO_YAML"] = str(YAML[scen])
    from services.graph import incidents as inc_mod
    from services.graph.fuse import (
        active_graph_kinds,
        build_similarity_graph,
        compute_idf,
        graph_entities,
        load_event_data,
    )
    from services.graph.schema import load_host_map

    p = scenario_paths(scen, variant)
    for k, v in p.items():
        if not v.exists():
            raise SystemExit(f"missing {scen}[{variant}] artifact: {v}")

    df, entities = load_event_data(p["events"], p["scores"])
    gent = graph_entities(entities, df)
    kinds = active_graph_kinds(df, entities)
    nxg = build_similarity_graph(df, gent, compute_idf(gent, len(df)))

    ids = df["event_id"].astype(str).tolist()
    edges = []
    for u, v, d in nxg.edges(data=True):
        shared = {k for k, _ in (gent.get(u, set()) & gent.get(v, set()))}
        edges.append(GraphEdge(source=u, destination=v,
                               edge_type="+".join(sorted(shared)) or "unknown",
                               weight=float(d.get("weight", 1.0))))
    g = GraphSnapshot(
        graph_id=f"{scen}.{variant}", dataset_id=f"prahari.{scen}",
        nodes=[GraphNode(node_id=e, node_type="event", attr_index=i)
               for i, e in enumerate(ids)],
        edges=edges,
        config={"pivots": sorted(kinds), "construction": "frozen services.graph.fuse"},
    )
    assert_topology_clean(g)

    events = [json.loads(x) for x in p["events"].read_text().splitlines() if x.strip()]
    from packages.research.graph.scenarios import lateral_pairs

    lat = lateral_pairs(events, load_host_map())
    inc_mod._has_lateral = lambda hosts: any(q <= set(hosts) for q in lat)

    gt = json.loads(p["gt"].read_text())
    malicious = {e["event_id"] for e in gt["events"]}
    anomaly = df["anomaly_score"].to_numpy(dtype=float)

    return {
        "scenario": scen, "variant": variant, "df": df, "entities": entities,
        "gent": gent, "nx": nxg, "graph": g, "event_ids": ids, "anomaly": anomaly,
        "malicious": malicious, "y": np.array([e in malicious for e in ids]),
        "inc_mod": inc_mod, "degrees": OPS.degrees(g, ids),
        "fingerprints": {
            "graph_sha256": fingerprint_graph(g).graph_sha256,
            "anomaly_sha256": sha256_json([round(float(x), 12) for x in anomaly]),
            "events_sha256": sha256_file(p["events"]),
            "features_sha256": sha256_file(p["features"]),
            "scores_sha256": sha256_file(p["scores"]),
            "gt_sha256": sha256_file(p["gt"]),
            "yaml_sha256": sha256_file(YAML[scen]),
            "tau": inc_mod.TAU,
            "n_events": len(ids), "n_edges": g.n_edges,
        },
    }


def assert_frozen_inputs(records: list[dict]) -> None:
    """§F — prove that only the operator varied within a scenario."""
    by = {}
    for r in records:
        i = r["identity"]
        by.setdefault((i["scenario"], i["variant"], i.get("topology", "real")), set()).add(
            (r["provenance"]["fingerprints"]["graph_sha256"],
             r["provenance"]["fingerprints"]["anomaly_sha256"],
             r["provenance"]["fingerprints"]["tau"])
        )
    for k, v in by.items():
        if len(v) > 1:
            raise FrozenInputViolation(
                f"{k}: fusion arms did not share identical inputs — "
                f"{len(v)} distinct (graph, anomaly, TAU) triples"
            )


# --------------------------------------------------------------------------
def evaluate(ctx: dict, fused: np.ndarray) -> dict:
    y, inc = ctx["y"], ctx["inc_mod"]
    em = event_metrics(y, fused, fpr_budgets=())
    n = len(fused)

    mt = metrics_at_threshold(y, fused, inc.TAU)
    frozen_op = {"tau": inc.TAU, "actual_fpr": round(mt["fpr"], 5),
                 "alerts": int(mt["tp"] + mt["fp"]), "recall": round(mt["recall"], 5),
                 "precision": round(mt["precision"], 5), "tp": mt["tp"], "fp": mt["fp"]}

    fair, budget = {}, {}
    benign = fused[~y]
    for b in FPR_BUDGETS:
        thr = float(np.quantile(benign, 1.0 - b)) if benign.size else float("inf")
        m = metrics_at_threshold(y, fused, thr)
        fair[f"{b:g}"] = {"requested_fpr": b, "threshold": round(thr, 6),
                          "actual_fpr": round(m["fpr"], 5),
                          "alerts": int(m["tp"] + m["fp"]),
                          "recall": round(m["recall"], 5),
                          "precision": round(m["precision"], 5),
                          "tp": m["tp"], "fp": m["fp"]}
    order = np.argsort(-fused)
    for frac in FPR_BUDGETS:
        k = max(1, int(round(n * frac)))
        hit = int(y[order[:k]].sum())
        budget[f"{frac:g}"] = {"alerts": k, "true_positives": hit,
                               "recall": round(hit / max(1, int(y.sum())), 5),
                               "precision": round(hit / k, 5)}

    df = ctx["df"].copy()
    df["fused_score"] = fused
    # Phase 18: the operator being measured selects, stated explicitly now that
    # production's default selector is raw UEBA. Event set unchanged.
    sel = set(df.loc[df["fused_score"] >= inc.TAU, "event_id"])
    incidents = inc.assemble(df, ctx["entities"], ctx["nx"], events=sel)
    im = incident_metrics(incidents, ctx["malicious"])
    counts = [len(set(i["member_event_ids"]) & ctx["malicious"]) for i in incidents]
    top = incidents[int(np.argmax(counts))] if incidents else {"member_event_ids": []}
    wm = weak_signal_recovery(ctx["event_ids"], ctx["anomaly"], fused, ctx["malicious"],
                              set(top["member_event_ids"]), fused_tau=inc.TAU)
    sizes = [i["n_events"] for i in incidents] or [0]

    p = np.clip(fused, 0, 1)
    return {
        "roc_auc": em["roc_auc"], "pr_auc": em["pr_auc"],
        "frozen_operating_point": frozen_op,
        "fair_operating_points": fair, "equal_alert_budget": budget,
        "calibration": {"brier": round(brier_score(y, p), 6),
                        "ece": round(expected_calibration_error(y, p)["ece"], 6)},
        "downstream_frozen": {**im, **wm,
                              "largest_incident": int(max(sizes)),
                              "mean_incident_size": round(float(np.mean(sizes)), 1)},
        "score_distribution": OPS.score_distribution(fused, y, ctx["degrees"]),
    }


def run_operator(ctx: dict, opname: str, *, tag: str, graph=None,
                 topology: str = "real", label: str | None = None) -> dict:
    g = graph if graph is not None else ctx["graph"]
    fp = dict(ctx["fingerprints"])
    if graph is not None:
        fp = {**fp, "graph_sha256": fingerprint_graph(g).graph_sha256}
    ident = {"git_revision": git_provenance(_REPO_ROOT)["revision"],
             "scenario": ctx["scenario"], "variant": ctx["variant"],
             "operator": opname, "label": label or opname, "topology": topology,
             "tag": tag, "n_edges": g.n_edges}
    key = sha256_json({**ident, "fp": fp})[:16]
    path = RUNS / f"{tag}_{ctx['scenario']}_{ctx['variant']}_{ident['label']}_{topology}_{key}.json"
    if path.exists():
        return json.loads(path.read_text())

    t0 = time.perf_counter()
    fused = OPS.OPERATORS[opname](g, ctx["anomaly"], ctx["event_ids"])
    secs = time.perf_counter() - t0

    doc = {"identity": ident,
           "provenance": {"fingerprints": fp, "libraries": library_versions(),
                          "zero_parameter": True, "deterministic": True,
                          "uses_torch": False},
           "metrics": evaluate(ctx, fused),
           "efficiency": {"fusion_seconds": round(secs, 4), "parameters": 0,
                          "n_edges": g.n_edges, "n_nodes": len(ctx["event_ids"])}}
    RUNS.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, default=str))
    return doc


def row(d: dict) -> None:
    i, m = d["identity"], d["metrics"]
    ds, f1 = m["downstream_frozen"], m["fair_operating_points"]["0.01"]
    print(f"    {i['label']:<22} {i['topology']:<18} ROC={m['roc_auc']:.4f} "
          f"PR={m['pr_auc']:.4f} R@1%={f1['recall']:.3f} P@1%={f1['precision']:.3f} "
          f"inc={ds['top_recall_n']}/{ds['n_malicious']} prec={ds['top_precision']:.3f} "
          f"size={ds['top_size']}")


# --------------------------------------------------------------------------
def cmd_matrix(args) -> int:
    """TABLES 1-3: the full operator matrix on each FROZEN scenario."""
    rows = []
    for scen in args.scenarios:
        ctx = context(scen, "frozen")
        fp = ctx["fingerprints"]
        print(f"\n=== {scen}[frozen] events={fp['n_events']} edges={fp['n_edges']} "
              f"malicious={int(ctx['y'].sum())} TAU={fp['tau']}")
        print(f"    graph={fp['graph_sha256'][:16]} anomaly={fp['anomaly_sha256'][:16]}")
        for op in OPS.OPERATORS:
            d = run_operator(ctx, op, tag="matrix")
            rows.append(d)
            row(d)
    assert_frozen_inputs(rows)
    print("\n  FROZEN-INPUT ASSERTION PASSED: all arms shared one graph + anomaly + TAU")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "matrix.json").write_text(json.dumps(rows, indent=2, default=str))
    print(f"  wrote {OUT/'matrix.json'}\n")
    return 0


def _criterion(d: dict) -> float:
    """Selection metric: incident recall, tie-broken by incident precision.

    Deliberately operational rather than ROC: Phase 2 showed ROC ranks models
    almost inversely to their usefulness here.
    """
    ds = d["metrics"]["downstream_frozen"]
    return ds["top_recall"] + 0.25 * ds["top_precision"]


def cmd_select(args) -> int:
    """MODE A per-scenario + MODE B global selection, on DEV scenarios only."""
    dev: dict[str, dict[str, list[float]]] = {}
    dev_rows = []
    print("=== SELECTION on dev scenarios — frozen scenarios NOT touched ===")
    for scen in args.scenarios:
        dev[scen] = {op: [] for op in OPS.SELECTABLE}
        for seed in DEV_SEEDS:
            ctx = context(scen, str(seed))
            print(f"\n  {scen} dev seed {seed} (events={ctx['fingerprints']['n_events']}):")
            for op in OPS.SELECTABLE:
                d = run_operator(ctx, op, tag="select_dev")
                dev_rows.append(d)
                dev[scen][op].append(_criterion(d))
                ds = d["metrics"]["downstream_frozen"]
                print(f"    {op:<24} inc={ds['top_recall_n']}/{ds['n_malicious']} "
                      f"prec={ds['top_precision']:.3f} crit={_criterion(d):.4f}")
            # the incumbent, for reference only — never selectable
            d0 = run_operator(ctx, "F0_anomaly_lift", tag="select_dev")
            dev_rows.append(d0)
            ds = d0["metrics"]["downstream_frozen"]
            print(f"    {'F0_anomaly_lift (incumbent)':<24} inc={ds['top_recall_n']}"
                  f"/{ds['n_malicious']} prec={ds['top_precision']:.3f} "
                  f"crit={_criterion(d0):.4f}")

    # MODE A — per scenario
    mode_a = {s: max(((np.mean(v), op) for op, v in d.items() if v))[1]
              for s, d in dev.items()}
    # MODE B — one operator across s1 + s2 validation only
    pool = [s for s in ("s1", "s2") if s in dev]
    global_scores = {op: float(np.mean([np.mean(dev[s][op]) for s in pool]))
                     for op in OPS.SELECTABLE if all(dev[s][op] for s in pool)}
    mode_b = max(global_scores, key=global_scores.get)

    manifest = {
        "protocol": "operators ranked on independent dev scenarios; frozen "
                    "scenarios evaluated once after freezing the choice",
        "dev_seeds": list(DEV_SEEDS),
        "selection_metric": "incident_recall + 0.25 * incident_precision",
        "candidates": OPS.SELECTABLE,
        "excluded_from_selection": {"F0_anomaly_lift": "incumbent, reported for reference",
                                    "F_ueba_only": "no-fusion floor"},
        "mode_a_per_scenario": mode_a,
        "mode_b_global_pool": pool,
        "mode_b_scores": {k: round(v, 4) for k, v in sorted(
            global_scores.items(), key=lambda kv: -kv[1])},
        "mode_b_selected": mode_b,
        "reason": "highest mean selection criterion across s1+s2 dev scenarios, "
                  "computed without touching any frozen test scenario",
        "frozen_before_test": True,
        "selected_at": git_provenance(_REPO_ROOT)["revision"],
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "operator_selection_manifest.json").write_text(
        json.dumps(manifest, indent=2, default=str))
    print("\n  MODE A (per scenario):", mode_a)
    print("  MODE B global ranking:")
    for k, v in sorted(global_scores.items(), key=lambda kv: -kv[1]):
        print(f"    {k:<24} {v:.4f}")
    print(f"  MODE B SELECTED: {mode_b}")

    # ---- single evaluation on the frozen scenarios ----
    print("\n=== SINGLE evaluation on FROZEN scenarios (operator now frozen) ===")
    final = []
    for scen in args.scenarios:
        ctx = context(scen, "frozen")
        print(f"\n  {scen}:")
        for op, why in ((("F0_anomaly_lift"), "incumbent"),
                        (mode_a[scen], "MODE A per-scenario"),
                        (mode_b, "MODE B global")):
            d = run_operator(ctx, op, tag="final", label=f"{op}")
            d = {**d, "_why": why}
            final.append(d)
            print(f"    [{why:<20}]", end=" ")
            row(d)
    assert_frozen_inputs([f for f in final])
    (OUT / "final.json").write_text(json.dumps(
        {"manifest": manifest, "results": final}, indent=2, default=str))
    print(f"\n  wrote {OUT/'operator_selection_manifest.json'} and {OUT/'final.json'}\n")
    return 0


def cmd_controls(args) -> int:
    """TABLE 5 — real vs random vs degree-preserving, for the selected operator."""
    mpath = OUT / "operator_selection_manifest.json"
    if not mpath.exists():
        raise SystemExit("run `select` first — controls apply to the SELECTED operator")
    man = json.loads(mpath.read_text())
    ops = sorted({man["mode_b_selected"], *man["mode_a_per_scenario"].values(),
                  "F0_anomaly_lift"})
    rows = []
    for scen in args.scenarios:
        ctx = context(scen, "frozen")
        print(f"\n=== {scen} topology controls")
        for op in ops:
            for seed in args.seeds:
                for tname, gv in (("random", C.random_rewire(ctx["graph"], seed=seed)),
                                  ("degree_preserving",
                                   C.degree_preserving_rewire(ctx["graph"], seed=seed))):
                    d = run_operator(ctx, op, tag="controls", graph=gv, topology=tname,
                                     label=f"{op}|s{seed}")
                    rows.append(d)
                    row(d)
            d = run_operator(ctx, op, tag="controls", topology="real", label=f"{op}|real")
            rows.append(d)
            row(d)
    (OUT / "controls.json").write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {OUT/'controls.json'}\n")
    return 0


def cmd_analysis(args) -> int:
    """TABLE 6 — degree-stratified recall + score-distribution diagnosis."""
    out = {}
    for scen in args.scenarios:
        ctx = context(scen, "frozen")
        deg = ctx["degrees"]
        y = ctx["y"]
        buckets = OPS.degree_buckets(deg)
        per_op = {}
        for op in OPS.OPERATORS:
            fused = OPS.OPERATORS[op](ctx["graph"], ctx["anomaly"], ctx["event_ids"])
            thr = float(np.quantile(fused[~y], 0.99)) if (~y).any() else 1.0
            flagged = fused >= thr
            per_op[op] = {
                "score_distribution": OPS.score_distribution(fused, y, deg),
                "degree_strata": {
                    name: {
                        "n_events": int(mask.sum()),
                        "n_malicious": int((mask & y).sum()),
                        "recall_at_1pct_fpr": (
                            round(float((mask & y & flagged).sum() / max(1, (mask & y).sum())), 4)
                            if (mask & y).any() else None),
                        "mean_score": round(float(fused[mask].mean()), 4) if mask.any() else None,
                    } for name, mask in buckets.items()},
            }
        out[scen] = {"degree_summary": {
            "mean": round(float(deg.mean()), 2), "max": int(deg.max()),
            "isolated": int((deg == 0).sum()),
            "malicious_mean_degree": round(float(deg[y].mean()), 2) if y.any() else None,
            "benign_mean_degree": round(float(deg[~y].mean()), 2)},
            "operators": per_op}
        print(f"\n=== {scen} degree strata (recall @1% FPR by degree bucket)")
        hdr = f"    {'operator':<24}" + "".join(f"{b:>10}" for b in buckets)
        print(hdr)
        for op, v in per_op.items():
            cells = "".join(
                f"{(v['degree_strata'][b]['recall_at_1pct_fpr'] if v['degree_strata'][b]['recall_at_1pct_fpr'] is not None else float('nan')):>10.3f}"
                for b in buckets)
            print(f"    {op:<24}{cells}")
    (OUT).mkdir(parents=True, exist_ok=True)
    (OUT / "analysis.json").write_text(json.dumps(out, indent=2, default=str))
    (OUT / "formula_audit.json").write_text(json.dumps(OPS.formula_audit(), indent=2))
    print(f"\n  wrote {OUT/'analysis.json'} and {OUT/'formula_audit.json'}\n")
    return 0


def cmd_relations(args) -> int:
    """TABLE 10 — does the gain depend on one relation family?"""
    mpath = OUT / "operator_selection_manifest.json"
    op = json.loads(mpath.read_text())["mode_b_selected"] if mpath.exists() else "F2_degree_norm_mass"
    rows = []
    for scen in args.scenarios:
        ctx = context(scen, "frozen")
        present = sorted({k for e in ctx["graph"].edges for k in e.edge_type.split("+")})
        print(f"\n=== {scen} relation ablation for {op} — present: {present}")
        d = run_operator(ctx, op, tag="relations", label=f"{op}|ALL")
        rows.append(d)
        row(d)
        for fam in ("user", "host"):
            if fam not in present:
                print(f"    {fam:<10} UNAVAILABLE in {scen} — not fabricated")
                continue
            gc = C.ablate_edge_types(ctx["graph"], remove=(fam,))
            if gc.n_edges == 0:
                print(f"    no_{fam}: 0 edges — skipped")
                continue
            d = run_operator(ctx, op, tag="relations", graph=gc,
                             topology=f"no_{fam}", label=f"{op}|no_{fam}")
            rows.append(d)
            row(d)
        others = [f for f in present if f not in ("user", "host")]
        if others:
            gc = C.ablate_edge_types(ctx["graph"], remove=tuple(others))
            if gc.n_edges:
                d = run_operator(ctx, op, tag="relations", graph=gc,
                                 topology="no_other", label=f"{op}|no_other")
                rows.append(d)
                row(d)
    (OUT / "relations.json").write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {OUT/'relations.json'}\n")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="SENTINEL Phase 5 fusion attribution.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn, default in (("matrix", cmd_matrix, ["s1", "s2", "ot"]),
                              ("select", cmd_select, ["s1", "s2"]),
                              ("controls", cmd_controls, ["s1", "s2", "ot"]),
                              ("analysis", cmd_analysis, ["s1", "s2", "ot"]),
                              ("relations", cmd_relations, ["s1", "s2", "ot"])):
        p = sub.add_parser(name)
        p.add_argument("--scenarios", nargs="*", default=default)
        p.add_argument("--seeds", nargs="*", type=int, default=[42, 1, 7])
        p.set_defaults(fn=fn)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
