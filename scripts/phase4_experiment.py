#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 4 — OT topology attribution and precision.

  python scripts/phase4_experiment.py relations   # Table 1 + host dominance
  python scripts/phase4_experiment.py fusion      # non-ML vs GCN (B0-B6)
  python scripts/phase4_experiment.py controls    # random / degree / relation-preserving
  python scripts/phase4_experiment.py sparsify    # sparsification curve
  python scripts/phase4_experiment.py depth       # message-passing depth
  python scripts/phase4_experiment.py select      # LABEL-FREE selection on dev scenarios
  python scripts/phase4_experiment.py motifs      # explanatory motif analysis

FROZEN: UEBA features/weights, TAU, PR_ALPHA, incident assembly and scoring,
labels and scenario generation are untouched. The ONLY thing that varies is the
graph/fusion mechanism.

Selection discipline (§O): graph configuration is chosen on INDEPENDENT dev OT
scenarios (generator seeds 4242/777/31337), never on the frozen seed-1337 OT,
which is evaluated once at the end.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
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
from packages.research.graph import corrupt as C  # noqa: E402
from packages.research.graph import otfusion as OF  # noqa: E402
from packages.research.graph.contract import (  # noqa: E402
    GraphEdge,
    GraphNode,
    GraphSnapshot,
    assert_topology_clean,
    fingerprint_graph,
)
from packages.research.graph.gcn import (  # noqa: E402
    GCNConfig,
    GCNTrainConfig,
    train_and_score,
)

RUNS = _REPO_ROOT / "experiments" / "phase4" / "runs"
OUT = _REPO_ROOT / "experiments" / "phase4"
SEEDS = (42, 1, 7, 13, 2024)
FPR_BUDGETS = (0.001, 0.01, 0.05)
DEV_SEEDS = (4242, 777, 31337)

DATA = Path(os.getenv("PRAHARI_DATA_ROOT", "/Users/kartikbhardwaj/prahari/data"))
OT_YAML = _REPO_ROOT / "packages" / "scenario" / "ot_scenario.yaml"


# --------------------------------------------------------------------------
def ot_context(variant: str = "frozen") -> dict:
    """Load an OT scenario (frozen seed-1337, or a dev scenario) end to end."""
    import pandas as pd

    os.environ["PRAHARI_SCENARIO_YAML"] = str(OT_YAML)
    from services.graph import incidents as inc_mod
    from services.graph.fuse import (
        build_similarity_graph,
        compute_idf,
        load_event_data,
    )
    from services.graph.schema import load_host_map
    from services.ueba.features import (
        FEATURE_COLUMNS,
        OT_FEATURE_COLUMNS,
        PEER_FEATURE_COLUMNS,
        SEQ_FEATURE_COLUMNS,
        assert_no_leakage,
    )

    d = DATA / ("ot" if variant == "frozen" else f"ot_dev{variant}")
    paths = {"events": d / "events.jsonl", "scores": d / "ueba_scores.csv",
             "features": d / "ueba_features.csv", "gt": d / "ground_truth.json"}
    for p in paths.values():
        if not p.exists():
            raise SystemExit(f"missing OT artifact: {p}")

    df, entities = load_event_data(paths["events"], paths["scores"])
    events = [json.loads(x) for x in paths["events"].read_text().splitlines() if x.strip()]
    hm = load_host_map()
    entities_plus = OF.asset_entities(events, entities, hm)

    feats = pd.read_csv(paths["features"])
    cols = FEATURE_COLUMNS + [
        c for c in OT_FEATURE_COLUMNS + SEQ_FEATURE_COLUMNS + PEER_FEATURE_COLUMNS
        if c in feats.columns
    ]
    assert_no_leakage(cols)
    order = df["event_id"].astype(str).tolist()
    X = feats.set_index("event_id").loc[order, cols].to_numpy(dtype=float)
    anomaly = df["anomaly_score"].to_numpy(dtype=float)
    X = np.column_stack([X, anomaly])

    gt = json.loads(paths["gt"].read_text())
    malicious = {e["event_id"] for e in gt["events"]}
    y = np.array([e in malicious for e in order])

    from packages.research.graph.scenarios import lateral_pairs

    lat = lateral_pairs(events, hm)
    inc_mod._has_lateral = lambda hosts: any(p <= set(hosts) for p in lat)

    return {
        "variant": variant, "df": df, "events": events, "hm": hm,
        "entities": entities, "entities_plus": entities_plus,
        "X": X, "feature_columns": [*cols, "anomaly_score"], "anomaly": anomaly,
        "malicious": malicious, "event_ids": order, "y": y, "inc_mod": inc_mod,
        "paths": paths,
        "_build": (build_similarity_graph, compute_idf),
        "fingerprints": {
            "events_sha256": sha256_file(paths["events"]),
            "scores_sha256": sha256_file(paths["scores"]),
            "features_sha256": sha256_file(paths["features"]),
            "ground_truth_sha256": sha256_file(paths["gt"]),
            "scenario_yaml_sha256": sha256_file(OT_YAML),
            "feature_schema_sha256": sha256_json([*cols, "anomaly_score"]),
        },
    }


def build_graph(oc: dict, kinds: tuple[str, ...], *, with_plc: bool = False,
                label: str = "") -> GraphSnapshot:
    """Similarity graph over a chosen set of entity pivots (frozen construction)."""
    build_similarity_graph, compute_idf = oc["_build"]
    src = oc["entities_plus"] if with_plc else oc["entities"]
    gent = OF.restrict(src, set(kinds))
    idf = compute_idf(gent, len(oc["df"]))
    nxg = build_similarity_graph(oc["df"], gent, idf)

    ent_of = gent
    edges = []
    for u, v, dd in nxg.edges(data=True):
        shared = {k for k, _ in (ent_of.get(u, set()) & ent_of.get(v, set()))}
        edges.append(GraphEdge(source=u, destination=v,
                               edge_type="+".join(sorted(shared)) or "unknown",
                               weight=float(dd.get("weight", 1.0))))
    nodes = [GraphNode(node_id=e, node_type="event", attr_index=i)
             for i, e in enumerate(oc["event_ids"])]
    g = GraphSnapshot(
        graph_id=f"ot.{oc['variant']}.{label or '+'.join(sorted(kinds))}",
        dataset_id=f"prahari.ot.{oc['variant']}",
        nodes=nodes, edges=edges,
        config={"pivots": sorted(kinds), "with_plc": with_plc,
                "construction": "frozen services.graph.fuse.build_similarity_graph"},
        feature_columns=tuple(oc["feature_columns"]), node_features=oc["X"],
    )
    assert_topology_clean(g)
    return g


# --------------------------------------------------------------------------
def evaluate(oc: dict, fused: np.ndarray) -> dict:
    """Event metrics, FOUR operating-point modes, calibration, frozen downstream."""
    y = oc["y"]
    inc_mod = oc["inc_mod"]
    em = event_metrics(y, fused, fpr_budgets=())
    n = len(fused)

    tau = inc_mod.TAU
    mt = metrics_at_threshold(y, fused, tau)
    frozen_op = {"tau": tau, "threshold": tau, "actual_fpr": round(mt["fpr"], 5),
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

    # fixed-precision comparison: smallest alert set reaching a target precision
    fixed_prec = {}
    cum = np.cumsum(y[order])
    ks = np.arange(1, n + 1)
    prec_curve = cum / ks
    for target in (0.5, 0.75):
        ok = np.where(prec_curve >= target)[0]
        if ok.size:
            k = int(ok[-1]) + 1
            fixed_prec[f"{target:g}"] = {
                "alerts": k, "recall": round(float(cum[k - 1] / max(1, y.sum())), 5),
                "precision": round(float(prec_curve[k - 1]), 5)}
        else:
            fixed_prec[f"{target:g}"] = {"alerts": 0, "recall": 0.0, "precision": 0.0,
                                         "note": "target precision never reached"}

    dfx = oc["df"].copy()
    dfx["fused_score"] = fused
    # Phase 18: measured operator selects; stated explicitly. Set unchanged.
    sel = set(dfx.loc[dfx["fused_score"] >= inc_mod.TAU, "event_id"])
    incidents = inc_mod.assemble(dfx, oc["entities"], _nx_from(oc), events=sel)
    im = incident_metrics(incidents, oc["malicious"])
    counts = [len(set(i["member_event_ids"]) & oc["malicious"]) for i in incidents]
    top = incidents[int(np.argmax(counts))] if incidents else {"member_event_ids": []}
    wm = weak_signal_recovery(oc["event_ids"], oc["anomaly"], fused, oc["malicious"],
                              set(top["member_event_ids"]), fused_tau=tau)

    p = np.clip(fused, 0, 1)
    return {
        "roc_auc": em["roc_auc"], "pr_auc": em["pr_auc"],
        "frozen_operating_point": frozen_op,
        "fair_operating_points": fair,
        "equal_alert_budget": budget,
        "fixed_precision": fixed_prec,
        "calibration": {"brier": round(brier_score(y, p), 6),
                        "ece": round(expected_calibration_error(y, p)["ece"], 6)},
        "downstream_frozen": {**im, **wm},
    }


_NX_CACHE: dict = {}


def _nx_from(oc: dict):
    """The FROZEN incident-assembly graph — always the original pivots.

    Incident assembly is downstream and must not change between arms, so it
    always uses the frozen similarity graph regardless of which graph the fusion
    arm was computed on.
    """
    key = oc["variant"]
    if key not in _NX_CACHE:
        build_similarity_graph, compute_idf = oc["_build"]
        from services.graph.fuse import graph_entities

        gent = graph_entities(oc["entities"], oc["df"])
        _NX_CACHE[key] = build_similarity_graph(oc["df"], gent, compute_idf(gent, len(oc["df"])))
    return _NX_CACHE[key]


def gcn_score(oc: dict, g: GraphSnapshot, seed: int, *, layers_hint: str = "2hop",
              use_graph: bool = True) -> tuple[np.ndarray, dict]:
    from packages.research.graph.build import identity_adjacency, to_sparse_adjacency

    A = None if not use_graph else (
        identity_adjacency(g) if layers_hint == "identity" else to_sparse_adjacency(g)
    )
    cfg = GCNConfig(n_features=oc["X"].shape[1], hidden=64, latent=32, use_graph=use_graph)
    res = train_and_score(oc["X"], A, cfg, GCNTrainConfig(seed=seed))
    return OF.pct(res["error"]), res["efficiency"]


def record(oc: dict, label: str, arm: str, fused: np.ndarray, *, g: GraphSnapshot | None,
           seed: int | None, tag: str, efficiency: dict | None = None,
           extra: dict | None = None) -> dict:
    gfp = fingerprint_graph(g).to_dict() if g is not None else {}
    ident = {"git_revision": git_provenance(_REPO_ROOT)["revision"],
             "scenario": f"ot.{oc['variant']}", "arm": arm, "label": label,
             "seed": seed, "tag": tag,
             "graph_sha256": gfp.get("graph_sha256", ""),
             "n_edges": gfp.get("n_edges", 0), "n_nodes": gfp.get("n_nodes", 0),
             "graph_config": (g.config if g is not None else {}),
             **(extra or {})}
    key = sha256_json(ident)[:16]
    path = RUNS / f"{tag}_{oc['variant']}_{label}_s{seed}_{key}.json"
    if path.exists():
        return json.loads(path.read_text())
    doc = {"identity": ident,
           "provenance": {"libraries": library_versions(),
                          "input_fingerprints": oc["fingerprints"]},
           "metrics": evaluate(oc, fused),
           "efficiency": efficiency or {"deterministic": True, "trainable_parameters": 0}}
    RUNS.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, default=str))
    return doc


def row(d: dict) -> None:
    i, m = d["identity"], d["metrics"]
    ds, f1 = m["downstream_frozen"], m["fair_operating_points"]["0.01"]
    print(f"    {i['label']:<26} seed={str(i['seed']):<5} ROC={m['roc_auc']:.4f} "
          f"PR={m['pr_auc']:.4f} R@1%={f1['recall']:.3f} P@1%={f1['precision']:.3f} "
          f"inc={ds['top_recall_n']}/{ds['n_malicious']} prec={ds['top_precision']:.3f} "
          f"E={i['n_edges']}")


# --------------------------------------------------------------------------
#: Relation subsets. Only pivots that ACTUALLY EXIST in the OT scenario are
#: evaluated; requested subsets with no corresponding entity are reported as
#: GRAPH_EXPERIMENT_UNAVAILABLE rather than invented.
RELATION_SETS = {
    "R01_all": ("host", "user", "process", "file", "extip"),
    "R02_no_host": ("user", "process", "file", "extip"),
    "R03_user_only": ("user",),
    "R04_process_only": ("process",),
    "R05_file_only": ("file",),
    "R06_extip_only": ("extip",),
    "R07_host_only": ("host",),
    "R08_user_process": ("user", "process"),
    "R09_user_file": ("user", "file"),
    "R10_host_user": ("host", "user"),
    "R11_plc_only": ("plc",),
    "R12_user_plc": ("user", "plc"),
    "R13_all_plus_plc": ("host", "user", "process", "file", "extip", "plc"),
    "R14_no_host_plus_plc": ("user", "process", "file", "extip", "plc"),
    "R15_host_plc": ("host", "plc"),
}


def cmd_relations(args) -> int:
    """TABLE 1 relation attribution + host-dominance quantification."""
    rows, stats = [], {}
    for variant in args.variants:
        oc = ot_context(variant)
        avail = set(OF.present_kinds(oc["entities_plus"]))
        print(f"\n=== OT[{variant}] pivots present: {sorted(avail)}")
        print(f"    input fingerprints: events={oc['fingerprints']['events_sha256'][:12]} "
              f"features={oc['fingerprints']['features_sha256'][:12]}")

        for name, kinds in RELATION_SETS.items():
            usable = tuple(k for k in kinds if k in avail)
            if not usable:
                print(f"    {name:<26} GRAPH_EXPERIMENT_UNAVAILABLE "
                      f"(no {'/'.join(kinds)} entities in OT)")
                continue
            g = build_graph(oc, usable, with_plc="plc" in usable, label=name)
            if g.n_edges == 0:
                print(f"    {name:<26} 0 edges — skipped")
                continue
            for fname, fn in (("F5_anomaly_lift", OF.anomaly_lift),
                              ("F1_neighbour_mean",
                               lambda gg, a, i: OF.neighbour_mean(gg, a, i, blend=0.5))):
                fused = fn(g, oc["anomaly"], oc["event_ids"])
                d = record(oc, f"{name}|{fname}", "R", fused, g=g, seed=None,
                           tag="relations", extra={"pivots": list(usable),
                                                   "fusion": fname})
                rows.append(d)
                row(d)
            stats[f"{variant}:{name}"] = OF.graph_stats(g, oc["y"], oc["event_ids"])

    (OUT).mkdir(parents=True, exist_ok=True)
    (OUT / "relations.json").write_text(json.dumps(rows, indent=2, default=str))
    (OUT / "graph_stats.json").write_text(json.dumps(stats, indent=2, default=str))
    print(f"\n  wrote {OUT/'relations.json'} and {OUT/'graph_stats.json'}\n")
    return 0


def cmd_fusion(args) -> int:
    """B0-B6: existing fusion, ALL non-ML fusions, and the GCN on each graph."""
    rows = []
    graphs = {
        "B2_full": ("host", "user", "process", "file", "extip"),
        "B3_host_pruned": ("user", "process", "file", "extip"),
        "B4_user_only": ("user",),
        "B5_non_host": ("user", "process", "file", "extip"),
        "B6_user_plc": ("user", "plc"),
    }
    for variant in args.variants:
        oc = ot_context(variant)
        avail = set(OF.present_kinds(oc["entities_plus"]))
        print(f"\n=== OT[{variant}] fusion comparison")

        # B0 — the incumbent, on the frozen graph
        gfull = build_graph(oc, tuple(k for k in graphs["B2_full"] if k in avail),
                            label="B0")
        d = record(oc, "B0_prahari_fusion", "B0",
                   OF.anomaly_lift(gfull, oc["anomaly"], oc["event_ids"]),
                   g=gfull, seed=None, tag="fusion")
        rows.append(d)
        row(d)

        # UEBA alone — no graph at all
        d = record(oc, "B_ueba_only", "B-", OF.pct(oc["anomaly"]), g=None, seed=None,
                   tag="fusion")
        rows.append(d)
        row(d)

        for gname, kinds in graphs.items():
            usable = tuple(k for k in kinds if k in avail)
            if not usable:
                print(f"    {gname:<26} GRAPH_EXPERIMENT_UNAVAILABLE")
                continue
            g = build_graph(oc, usable, with_plc="plc" in usable, label=gname)
            if g.n_edges == 0:
                continue
            # B1 — every non-ML fusion on this graph
            for fname, fn in OF.NON_ML_FUSIONS.items():
                fused = fn(g, oc["anomaly"], oc["event_ids"])
                d = record(oc, f"{gname}|{fname}", "B1", fused, g=g, seed=None,
                           tag="fusion", extra={"fusion": fname})
                rows.append(d)
                row(d)
            # B2-B6 — the GCN on the same graph, 5 seeds
            for seed in args.seeds:
                fused, eff = gcn_score(oc, g, seed)
                d = record(oc, f"{gname}|GCN", gname.split("_")[0], fused, g=g,
                           seed=seed, tag="fusion", efficiency=eff,
                           extra={"fusion": "GCN"})
                rows.append(d)
                row(d)

    (OUT).mkdir(parents=True, exist_ok=True)
    (OUT / "fusion.json").write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {OUT/'fusion.json'}\n")
    return 0


def cmd_controls(args) -> int:
    """Random / degree-preserving / relation-preserving controls on the best graphs."""
    rows = []
    for variant in args.variants:
        oc = ot_context(variant)
        avail = set(OF.present_kinds(oc["entities_plus"]))
        print(f"\n=== OT[{variant}] topology controls")
        for gname, kinds in (("full", ("host", "user", "process", "file", "extip")),
                             ("user_only", ("user",))):
            usable = tuple(k for k in kinds if k in avail)
            g = build_graph(oc, usable, label=gname)
            if g.n_edges == 0:
                continue
            variants = {
                "real": g,
                "random": None, "degree_preserving": None, "relation_preserving": None,
            }
            for seed in args.seeds:
                variants["random"] = C.random_rewire(g, seed=seed)
                variants["degree_preserving"] = C.degree_preserving_rewire(g, seed=seed)
                variants["relation_preserving"] = OF.relation_preserving_rewire(g, seed=seed)
                for vname, gv in variants.items():
                    if vname == "real" and seed != args.seeds[0]:
                        continue
                    # deterministic non-ML fusion on each topology
                    fused = OF.neighbour_mean(gv, oc["anomaly"], oc["event_ids"], blend=0.5)
                    d = record(oc, f"{gname}|{vname}|F1", "CTRL", fused, g=gv,
                               seed=seed, tag="controls", extra={"topology": vname})
                    rows.append(d)
                    row(d)
    (OUT / "controls.json").write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {OUT/'controls.json'}\n")
    return 0


def cmd_sparsify(args) -> int:
    """TABLE 5 sparsification curve under three deterministic deletion rules."""
    rows = []
    for variant in args.variants:
        oc = ot_context(variant)
        avail = set(OF.present_kinds(oc["entities_plus"]))
        g = build_graph(oc, tuple(k for k in ("host", "user", "process", "file", "extip")
                                  if k in avail), label="full")
        print(f"\n=== OT[{variant}] sparsification (full graph {g.n_edges} edges)")
        for rule in ("random", "lowest_weight", "host_first"):
            for frac in (1.0, 0.75, 0.50, 0.25, 0.10, 0.05):
                gs = g if frac == 1.0 else OF.sparsify(g, keep_fraction=frac, rule=rule)
                if gs.n_edges == 0:
                    continue
                fused = OF.neighbour_mean(gs, oc["anomaly"], oc["event_ids"], blend=0.5)
                d = record(oc, f"{rule}|keep{int(frac*100)}", "SPARSE", fused, g=gs,
                           seed=None, tag="sparsify",
                           extra={"rule": rule, "keep_fraction": frac})
                rows.append(d)
                row(d)
    (OUT / "sparsify.json").write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {OUT/'sparsify.json'}\n")
    return 0


def cmd_depth(args) -> int:
    """Message-passing depth: features only, self-loop only, 1/2/3-hop."""
    rows = []
    for variant in args.variants:
        oc = ot_context(variant)
        avail = set(OF.present_kinds(oc["entities_plus"]))
        for gname, kinds in (("full", ("host", "user", "process", "file", "extip")),
                             ("user_only", ("user",))):
            usable = tuple(k for k in kinds if k in avail)
            g = build_graph(oc, usable, label=gname)
            if g.n_edges == 0:
                continue
            print(f"\n=== OT[{variant}] depth on {gname} ({g.n_edges} edges)")
            # non-ML depth: 1-hop vs 2-hop vs 3-hop diffusion
            for hops in (1, 2, 3):
                fused = OF.khop_mass(g, oc["anomaly"], oc["event_ids"], hops=hops)
                d = record(oc, f"{gname}|nonml_{hops}hop", "DEPTH", fused, g=g,
                           seed=None, tag="depth", extra={"hops": hops, "model": "khop"})
                rows.append(d)
                row(d)
            # GCN depth proxies: no graph / identity / real
            for mode, ug, hint in (("features_only", False, "none"),
                                   ("self_loop_only", True, "identity"),
                                   ("real_2hop", True, "2hop")):
                for seed in args.seeds[:3]:
                    fused, eff = gcn_score(oc, g, seed, layers_hint=hint, use_graph=ug)
                    d = record(oc, f"{gname}|gcn_{mode}", "DEPTH", fused, g=g, seed=seed,
                               tag="depth", efficiency=eff, extra={"mode": mode})
                    rows.append(d)
                    row(d)
    (OUT / "depth.json").write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {OUT/'depth.json'}\n")
    return 0


def cmd_select(args) -> int:
    """LABEL-FREE-BY-CONSTRUCTION selection, then ONE evaluation on the frozen OT.

    §O forbids choosing the graph configuration with test labels. The frozen
    seed-1337 OT scenario is the test set, so the configuration is chosen on
    three INDEPENDENT dev scenarios generated from the same frozen generator
    (seeds 4242/777/31337) and then applied unchanged.

    The dev scenarios do use their OWN labels to rank candidates — that is
    ordinary validation, not test leakage, because no dev scenario shares events
    with the frozen one. The frozen scenario is touched exactly once, at the end.
    """
    candidates = {
        "C1_full|F5_lift": (("host", "user", "process", "file", "extip"), "F5_anomaly_lift"),
        "C2_full|F1_mean": (("host", "user", "process", "file", "extip"), "F1_neighbour_mean"),
        "C3_userplc|F1": (("user", "plc"), "F1_neighbour_mean"),
        "C4_user|F1": (("user",), "F1_neighbour_mean"),
        "C5_user|F5_lift": (("user",), "F5_anomaly_lift"),
        "C6_nohost|F1": (("user", "process", "file", "extip"), "F1_neighbour_mean"),
        "C7_userplc|F4_khop2": (("user", "plc"), "F4_khop2_mass"),
        "C8_userplc|F3_degnorm": (("user", "plc"), "F3_degree_norm_mass"),
    }

    dev_scores: dict[str, list[float]] = {k: [] for k in candidates}
    dev_rows = []
    print("\n=== SELECTION on dev scenarios (frozen OT NOT touched) ===")
    for variant in [str(s) for s in DEV_SEEDS]:
        oc = ot_context(variant)
        avail = set(OF.present_kinds(oc["entities_plus"]))
        print(f"\n  dev seed {variant}:")
        for name, (kinds, fname) in candidates.items():
            usable = tuple(k for k in kinds if k in avail)
            if not usable:
                continue
            g = build_graph(oc, usable, with_plc="plc" in usable, label=name)
            if g.n_edges == 0:
                continue
            fused = OF.NON_ML_FUSIONS[fname](g, oc["anomaly"], oc["event_ids"])
            d = record(oc, name, "SELECT", fused, g=g, seed=None, tag="select",
                       extra={"pivots": list(usable), "fusion": fname})
            dev_rows.append(d)
            # selection criterion: incident recall first, then incident precision
            ds = d["metrics"]["downstream_frozen"]
            crit = ds["top_recall"] + 0.25 * ds["top_precision"]
            dev_scores[name].append(crit)
            print(f"    {name:<26} inc={ds['top_recall_n']}/{ds['n_malicious']} "
                  f"prec={ds['top_precision']:.3f} crit={crit:.4f} E={g.n_edges}")

    ranked = sorted(((np.mean(v), k) for k, v in dev_scores.items() if v), reverse=True)
    print("\n  dev ranking (mean criterion over 3 independent scenarios):")
    for s, k in ranked:
        print(f"    {k:<26} {s:.4f}")
    best = ranked[0][1]
    print(f"\n  SELECTED (label-free wrt the frozen scenario): {best}")

    print("\n=== SINGLE evaluation on the FROZEN OT scenario ===")
    oc = ot_context("frozen")
    avail = set(OF.present_kinds(oc["entities_plus"]))
    kinds, fname = candidates[best]
    usable = tuple(k for k in kinds if k in avail)
    g = build_graph(oc, usable, with_plc="plc" in usable, label=best)
    fused = OF.NON_ML_FUSIONS[fname](g, oc["anomaly"], oc["event_ids"])
    chosen = record(oc, f"SELECTED|{best}", "FINAL", fused, g=g, seed=None,
                    tag="select_final", extra={"pivots": list(usable), "fusion": fname,
                                               "selected_on": list(DEV_SEEDS)})
    row(chosen)

    gfull = build_graph(oc, tuple(k for k in ("host", "user", "process", "file", "extip")
                                  if k in avail), label="B0")
    base = record(oc, "B0_prahari_fusion", "FINAL",
                  OF.anomaly_lift(gfull, oc["anomaly"], oc["event_ids"]),
                  g=gfull, seed=None, tag="select_final")
    row(base)

    (OUT / "select.json").write_text(json.dumps(
        {"dev_ranking": [{"candidate": k, "criterion": s} for s, k in ranked],
         "selected": best, "dev_rows": dev_rows,
         "frozen_selected": chosen, "frozen_baseline": base}, indent=2, default=str))
    print(f"\n  wrote {OUT/'select.json'}\n")
    return 0


def cmd_motifs(args) -> int:
    """Explanatory motif analysis — descriptive only, never a classifier."""
    out = {}
    for variant in args.variants:
        oc = ot_context(variant)
        events = {e["event_id"]: e for e in oc["events"]}
        y = dict(zip(oc["event_ids"], oc["y"]))

        rows = []
        for eid in oc["event_ids"]:
            e = events[eid]
            actor = e.get("actor") or {}
            dst = e.get("dst") or {}
            raw = e.get("raw") or {}
            detail = str(raw.get("detail") or "")
            rows.append({
                "event_id": eid, "malicious": bool(y[eid]),
                "user": actor.get("user"), "host": actor.get("host"),
                "activity": e.get("activity"),
                "plc": dst.get("ip") if dst.get("port") == OF.MODBUS_PORT else None,
                "modbus_write": "write" in detail.lower(),
            })

        import pandas as pd

        df = pd.DataFrame(rows)
        mal, ben = df[df.malicious], df[~df.malicious]

        def enrich(col_combo):
            g_m = mal.groupby(col_combo).size()
            g_b = ben.groupby(col_combo).size()
            allk = sorted(set(g_m.index) | set(g_b.index), key=str)
            res = []
            for k in allk:
                m_ = int(g_m.get(k, 0))
                b_ = int(g_b.get(k, 0))
                if m_ + b_ == 0:
                    continue
                res.append({"motif": str(k), "malicious": m_, "benign": b_,
                            "malicious_share": round(m_ / (m_ + b_), 4),
                            "support": m_ + b_})
            return sorted(res, key=lambda r: (-r["malicious_share"], -r["malicious"]))

        out[variant] = {
            "user_host": enrich(["user", "host"])[:12],
            "user_host_plc": enrich(["user", "host", "plc"])[:12],
            "user_activity": enrich(["user", "activity"])[:12],
            "host_plc_write": enrich(["host", "plc", "modbus_write"])[:12],
            "totals": {"events": len(df), "malicious": int(df.malicious.sum())},
        }
        print(f"\n=== OT[{variant}] motifs — user->host->PLC (top by malicious share)")
        for r in out[variant]["user_host_plc"][:8]:
            print(f"    {r['motif']:<52} mal={r['malicious']:<4} ben={r['benign']:<5} "
                  f"share={r['malicious_share']:.3f}")

    (OUT).mkdir(parents=True, exist_ok=True)
    (OUT / "motifs.json").write_text(json.dumps(out, indent=2, default=str))
    print(f"\n  wrote {OUT/'motifs.json'}\n")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="SENTINEL Phase 4 — OT topology + precision.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in (("relations", cmd_relations), ("fusion", cmd_fusion),
                     ("controls", cmd_controls), ("sparsify", cmd_sparsify),
                     ("depth", cmd_depth), ("motifs", cmd_motifs)):
        p = sub.add_parser(name)
        p.add_argument("--variants", nargs="*", default=["frozen"])
        p.add_argument("--seeds", nargs="*", type=int, default=list(SEEDS))
        p.set_defaults(fn=fn)
    p = sub.add_parser("select")
    p.add_argument("--seeds", nargs="*", type=int, default=list(SEEDS))
    p.set_defaults(fn=cmd_select)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
