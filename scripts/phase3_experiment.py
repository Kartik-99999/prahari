#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 3 — topology attribution experiments.

  python scripts/phase3_experiment.py prahari --scenario s1 s2 ot
  python scripts/phase3_experiment.py ton
  python scripts/phase3_experiment.py corrupt --scenario s1 ot

Arms: G0 no-graph MLP · G1 identity GCN · G2 real graph · G3 random rewire ·
G4 degree-preserving rewire · G5 edge-type ablations · G6 temporal shuffle ·
G7 anomaly-withheld · G8 existing PageRank fusion.

The downstream PRAHARÍ pipeline is FROZEN: TAU, PR_ALPHA, incident assembly and
incident scoring are untouched. The ONLY thing that varies across G0-G8 is the
fusion representation, so any difference is attributable to topology.

Every run writes an immutable manifest to experiments/phase3/runs/.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.datasets.fingerprint import sha256_json  # noqa: E402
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
from packages.research.graph.build import (  # noqa: E402
    build_prahari_graph,
    identity_adjacency,
    to_sparse_adjacency,
)
from packages.research.graph.contract import fingerprint_graph, validate_graph  # noqa: E402
from packages.research.graph.gcn import GCNConfig, GCNTrainConfig, pct, train_and_score  # noqa: E402
from packages.research.graph.scenarios import lateral_pairs, select_scenario  # noqa: E402

RUNS = _REPO_ROOT / "experiments" / "phase3" / "runs"
OUT = _REPO_ROOT / "experiments" / "phase3"
SEEDS = (42, 1, 7, 13, 2024)
FPR_BUDGETS = (0.001, 0.01, 0.05)


# --------------------------------------------------------------------------
def prahari_context(scenario: str, *, with_anomaly: bool = True) -> dict:
    """Canonical scenario context: graph, features, labels, frozen downstream."""
    import pandas as pd

    from services.graph import incidents as inc_mod
    from services.graph.schema import load_host_map
    from services.ueba.features import (
        FEATURE_COLUMNS,
        OT_FEATURE_COLUMNS,
        PEER_FEATURE_COLUMNS,
        SEQ_FEATURE_COLUMNS,
        assert_no_leakage,
    )

    cfg = select_scenario(scenario)
    g, ctx = build_prahari_graph(scenario)
    df = ctx["df"]

    feats = pd.read_csv(cfg["features"])
    cols = FEATURE_COLUMNS + [
        c for c in OT_FEATURE_COLUMNS + SEQ_FEATURE_COLUMNS + PEER_FEATURE_COLUMNS
        if c in feats.columns
    ]
    assert_no_leakage(cols)
    order = df["event_id"].astype(str).tolist()
    X = feats.set_index("event_id").loc[order, cols].to_numpy(dtype=float)
    anomaly = df["anomaly_score"].to_numpy(dtype=float)
    if with_anomaly:
        X = np.column_stack([X, anomaly])
        cols = [*cols, "anomaly_score"]

    g.feature_columns = tuple(cols)
    g.node_features = X

    gt = json.loads(Path(cfg["gt"]).read_text())
    malicious = {e["event_id"] for e in gt["events"]}

    events = [json.loads(x) for x in Path(cfg["events"]).read_text().splitlines() if x.strip()]
    lat = lateral_pairs(events, load_host_map())
    inc_mod._has_lateral = lambda hosts: any(p <= set(hosts) for p in lat)

    return {
        "scenario": scenario, "graph": g, "ctx": ctx, "df": df, "X": X,
        "feature_columns": cols, "anomaly": anomaly, "malicious": malicious,
        "event_ids": order, "inc_mod": inc_mod,
        "y": np.array([e in malicious for e in order]),
    }


def frozen_downstream(pc: dict, fused: np.ndarray) -> dict:
    """FROZEN incident assembly — TAU, merge rules and scoring untouched."""
    inc_mod = pc["inc_mod"]
    df = pc["df"].copy()
    df["fused_score"] = fused
    # Phase 18: measured operator selects; stated explicitly. Set unchanged.
    sel = set(df.loc[df["fused_score"] >= inc_mod.TAU, "event_id"])
    incidents = inc_mod.assemble(df, pc["ctx"]["entities"], pc["ctx"]["nx"],
                                 events=sel)
    im = incident_metrics(incidents, pc["malicious"])
    counts = [len(set(i["member_event_ids"]) & pc["malicious"]) for i in incidents]
    top = incidents[int(np.argmax(counts))] if incidents else {"member_event_ids": []}
    wm = weak_signal_recovery(
        pc["event_ids"], pc["anomaly"], fused, pc["malicious"],
        set(top["member_event_ids"]), fused_tau=inc_mod.TAU,
    )
    return {**im, **wm,
            "alerts_above_tau": int((fused >= inc_mod.TAU).sum()),
            "tau": inc_mod.TAU}


def evaluate_scores(pc: dict, fused: np.ndarray) -> dict:
    """Event metrics + BOTH operating-point modes + mandatory calibration."""
    y = pc["y"]
    em = event_metrics(y, fused, fpr_budgets=())
    n = len(fused)

    # FROZEN drop-in: the existing TAU is the operating point
    tau = pc["inc_mod"].TAU
    m_tau = metrics_at_threshold(y, fused, tau)

    # FAIR: threshold set so the ACHIEVED FPR equals the budget
    fair = {}
    benign = fused[~y]
    for b in FPR_BUDGETS:
        thr = float(np.quantile(benign, 1.0 - b)) if benign.size else float("inf")
        m = metrics_at_threshold(y, fused, thr)
        fair[f"{b:g}"] = {
            "requested_fpr": b, "actual_fpr": round(m["fpr"], 5),
            "threshold": round(thr, 6),
            "alerts": int(m["tp"] + m["fp"]),
            "recall": round(m["recall"], 5), "precision": round(m["precision"], 5),
            "tp": m["tp"], "fp": m["fp"],
        }

    # equal alert budget
    order = np.argsort(-fused)
    budget = {}
    for frac in FPR_BUDGETS:
        k = max(1, int(round(n * frac)))
        hit = int(y[order[:k]].sum())
        budget[f"{frac:g}"] = {
            "alerts": k, "true_positives": hit,
            "recall": round(hit / max(1, int(y.sum())), 5),
            "precision": round(hit / k, 5),
        }

    p = np.clip(fused, 0, 1)
    return {
        "roc_auc": em["roc_auc"], "pr_auc": em["pr_auc"],
        "frozen_tau_operating_point": {
            "tau": tau, "actual_fpr": round(m_tau["fpr"], 5),
            "alerts": int(m_tau["tp"] + m_tau["fp"]),
            "recall": round(m_tau["recall"], 5),
            "precision": round(m_tau["precision"], 5),
            "tp": m_tau["tp"], "fp": m_tau["fp"],
        },
        "fair_operating_points": fair,
        "equal_alert_budget": budget,
        "calibration": {
            "brier": round(brier_score(y, p), 6),
            "ece": round(expected_calibration_error(y, p)["ece"], 6),
            "note": "fused scores are percentile-ranked, so already in [0,1]",
        },
    }


def pagerank_fusion(pc: dict) -> np.ndarray:
    """G8 — the existing PRAHARÍ anomaly-lift fusion, unchanged."""
    from services.graph.fuse import run_fusion

    return run_fusion(pc["ctx"]["nx"], pc["df"])["fused_score"].to_numpy(dtype=float)


# --------------------------------------------------------------------------
def _adjacency_for(arm: str, g, seed: int):
    if arm == "G0":
        return None, g
    if arm == "G1":
        return identity_adjacency(g), g
    if arm == "G2" or arm == "G7":
        return to_sparse_adjacency(g), g
    if arm == "G3":
        gc = C.random_rewire(g, seed=seed)
        return to_sparse_adjacency(gc), gc
    if arm == "G4":
        gc = C.degree_preserving_rewire(g, seed=seed)
        return to_sparse_adjacency(gc), gc
    raise KeyError(arm)


def run_arm(pc: dict, arm: str, seed: int, *, tag: str,
            graph_override=None, label: str | None = None,
            X_override: np.ndarray | None = None) -> dict:
    g = graph_override if graph_override is not None else pc["graph"]
    X = X_override if X_override is not None else pc["X"]

    if arm == "G8":
        fused = pagerank_fusion(pc)
        eff = {"trainable_parameters": 0, "train_seconds": 0.0,
               "note": "deterministic PageRank; no training"}
        gfp = fingerprint_graph(pc["graph"]).to_dict()
    else:
        A, gused = _adjacency_for(arm if arm in ("G0", "G1", "G2", "G3", "G4") else "G2",
                                  g, seed)
        gfp = fingerprint_graph(gused).to_dict()
        cfg = GCNConfig(n_features=X.shape[1], hidden=64, latent=32,
                        use_graph=arm != "G0")
        res = train_and_score(X, A, cfg, GCNTrainConfig(seed=seed))
        fused = pct(res["score"])
        eff = res["efficiency"]

    ident = {
        "git_revision": git_provenance(_REPO_ROOT)["revision"],
        "scenario": pc["scenario"], "arm": arm, "label": label or arm, "seed": seed,
        "graph_sha256": gfp["graph_sha256"], "edge_sha256": gfp["edge_sha256"],
        "n_nodes": gfp["n_nodes"], "n_edges": gfp["n_edges"],
        "feature_columns": list(pc["feature_columns"]) if X_override is None else "withheld_anomaly",
        "n_features": int(X.shape[1]), "tag": tag,
    }
    key = sha256_json(ident)[:16]
    path = RUNS / f"{tag}_{pc['scenario']}_{label or arm}_s{seed}_{key}.json"
    if path.exists():
        return json.loads(path.read_text())

    doc = {
        "identity": ident,
        "provenance": {"libraries": library_versions(),
                       "graph_config": (graph_override or pc["graph"]).config},
        "metrics": evaluate_scores(pc, fused),
        "downstream_frozen": frozen_downstream(pc, fused),
        "efficiency": eff,
    }
    RUNS.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, default=str))
    return doc


def _row(d: dict) -> None:
    i, m, ds = d["identity"], d["metrics"], d["downstream_frozen"]
    f1 = m["fair_operating_points"]["0.01"]
    print(f"    {i['label']:<22} seed={i['seed']:<5} ROC={m['roc_auc']:.4f} "
          f"PR={m['pr_auc']:.4f} fairR@1%={f1['recall']:.3f} "
          f"inc={ds['top_recall_n']}/{ds['n_malicious']} prec={ds['top_precision']:.3f} "
          f"alerts={ds['alerts_above_tau']:<5} E={i['n_edges']}")


def cmd_prahari(args) -> int:
    rows = []
    for sc in args.scenario:
        pc = prahari_context(sc)
        g = pc["graph"]
        print(f"\n=== PRAHARÍ {sc} — nodes={g.n_nodes} edges={g.n_edges} "
              f"mode={g.config['auto_mode']} features={pc['X'].shape[1]}")
        print(f"    graph_sha256={fingerprint_graph(g).graph_sha256[:32]}")
        assert not validate_graph(g), validate_graph(g)

        d = run_arm(pc, "G8", 0, tag="main", label="G8_pagerank")
        rows.append(d)
        _row(d)
        for arm, lbl in (("G0", "G0_mlp_nograph"), ("G1", "G1_gcn_identity"),
                         ("G2", "G2_gcn_real"), ("G3", "G3_gcn_random"),
                         ("G4", "G4_gcn_degpreserve")):
            for seed in args.seeds:
                d = run_arm(pc, arm, seed, tag="main", label=lbl)
                rows.append(d)
                _row(d)

        # G7 — anomaly withheld
        pc7 = prahari_context(sc, with_anomaly=False)
        for seed in args.seeds:
            d = run_arm(pc7, "G2", seed, tag="main", label="G7_real_no_anomaly",
                        X_override=pc7["X"])
            rows.append(d)
            _row(d)

    out = OUT / "summary_prahari.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {out}\n")
    return 0


def cmd_corrupt(args) -> int:
    """G5 edge-type ablation, G6 temporal shuffle, and the corruption sweep."""
    rows = []
    for sc in args.scenario:
        pc = prahari_context(sc)
        g = pc["graph"]
        present = sorted({k for e in g.edges for k in e.edge_type.split("+")})
        print(f"\n=== PRAHARÍ {sc} corruption — relations present: {present}")

        for rel in present:
            gc = C.ablate_edge_types(g, remove=(rel,))
            if gc.n_edges == 0:
                print(f"    ablate:{rel} -> 0 edges, skipped")
                continue
            for seed in args.seeds[:3]:
                d = run_arm(pc, "G2", seed, tag="corrupt", label=f"G5_no_{rel}",
                            graph_override=gc)
                rows.append(d)
                _row(d)

        for frac in (0.10, 0.25, 0.50):
            gc = C.delete_edges(g, fraction=frac, seed=42)
            for seed in args.seeds[:3]:
                d = run_arm(pc, "G2", seed, tag="corrupt",
                            label=f"G5b_del{int(frac * 100)}", graph_override=gc)
                rows.append(d)
                _row(d)

        gc = C.permute_edge_types(g, seed=42)
        for seed in args.seeds[:3]:
            d = run_arm(pc, "G2", seed, tag="corrupt", label="G5c_permute_types",
                        graph_override=gc)
            rows.append(d)
            _row(d)

        gt = C.temporal_shuffle(g, seed=42)
        status = gt.config.get("status")
        if status:
            print(f"    G6 temporal: {status} ({gt.config.get('reason')})")
        else:
            for seed in args.seeds[:3]:
                d = run_arm(pc, "G2", seed, tag="corrupt", label="G6_temporal_shuffle",
                            graph_override=gt)
                rows.append(d)
                _row(d)

    out = OUT / "summary_corrupt.json"
    out.write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {out}\n")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="SENTINEL Phase 3 topology attribution.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in (("prahari", cmd_prahari), ("corrupt", cmd_corrupt)):
        p = sub.add_parser(name)
        p.add_argument("--scenario", nargs="*", default=["s1", "s2", "ot"])
        p.add_argument("--seeds", nargs="*", type=int, default=list(SEEDS))
        p.set_defaults(fn=fn)
    p = sub.add_parser("ton")
    p.add_argument("--seeds", nargs="*", type=int, default=list(SEEDS))
    p.add_argument("--max-events", type=int, default=40000)
    p.add_argument("--attack-rate", type=float, default=None,
                   help="rebalance attacks to this prevalence (declared, hashed)")
    p.set_defaults(fn=cmd_ton)
    args = ap.parse_args()
    return args.fn(args)




# --------------------------------------------------------------------------
# TON_IoT — the primary public dataset. Event-level only: PRAHARÍ's incident
# assembly needs entity co-occurrence semantics this dataset does not carry, so
# no frozen-downstream comparison is claimed for it.
def ton_rebalance(ds, target_attack_rate: float, seed: int = 42):
    """Deterministically subsample ATTACKS to a realistic prevalence.

    TON_IoT's public `train_test_network.csv` is 76.3% attack. Unsupervised
    reconstruction-based anomaly detection assumes anomalies are RARE — with a
    76% "anomaly" rate the autoencoder simply learns the attack manifold and
    reconstruction error becomes ANTI-correlated with the label (measured: ROC
    0.23-0.29 for every arm, including the no-graph control).

    This is dataset construction, not model input — the same kind of label-aware
    stratification the historical CIC protocol uses — and it is declared in the
    graph config so it is inside the graph hash. The unbalanced result is
    reported too, as a caveat, not hidden.
    """
    import numpy as np

    y = ds.labels().to_numpy().astype(int)
    ben = np.where(y == 0)[0]
    att = np.where(y == 1)[0]
    n_att = int(round(len(ben) * target_attack_rate / (1 - target_attack_rate)))
    rng = np.random.default_rng(seed)
    keep_att = rng.choice(att, size=min(n_att, len(att)), replace=False)
    sel = np.sort(np.concatenate([ben, keep_att]))
    return sel


def ton_context(max_events: int, seed: int = 42, *, with_anomaly: bool = True,
                attack_rate: float | None = None) -> dict:
    import pandas as pd

    from packages.datasets.adapters.ton_iot import TONIoTAdapter
    from packages.datasets.fingerprint import fingerprint_dataset
    from packages.research.graph.build import build_ton_iot_graph

    from packages.datasets.contract import FieldRole

    ad = TONIoTAdapter()
    ds = ad.build()
    fp = fingerprint_dataset(ds).to_dict()
    M = ds.model_matrix()   # leakage barrier enforced here

    # Numeric columns pass through; categoricals are one-hot encoded with a
    # deterministic cardinality cap (rare levels collapse to __other__), because
    # a GCN needs a numeric matrix and an unbounded one-hot would let a rare
    # level act as an identifier for a single event.
    num_cols = ds.schema.names(FieldRole.FEATURE_NUMERIC)
    cat_cols = ds.schema.names(FieldRole.FEATURE_CATEGORICAL)
    parts, cols = [M[num_cols].to_numpy(dtype=float)], list(num_cols)
    CAP = 16
    for c in cat_cols:
        vc = M[c].astype(str).value_counts()
        levels = list(vc.index[:CAP])
        lv = M[c].astype(str).where(M[c].astype(str).isin(levels), "__other__")
        d = pd.get_dummies(lv, prefix=c).astype(float)
        d = d.reindex(sorted(d.columns), axis=1)
        parts.append(d.to_numpy(dtype=float))
        cols += list(d.columns)
    X_all = np.concatenate(parts, axis=1)

    rebalance = None
    if attack_rate is not None:
        sel = ton_rebalance(ds, attack_rate, seed)
        ds.frame = ds.frame.iloc[sel].reset_index(drop=True)
        X_all = X_all[sel]
        rebalance = {"target_attack_rate": attack_rate, "seed": seed,
                     "n_after": int(len(sel))}

    g = build_ton_iot_graph(
        ds, max_events=max_events, seed=seed,
        dataset_fingerprint=fp, split_sha256=ds.split.sha256 if ds.split else "",
        feature_columns=cols, node_features=X_all,
    )
    # align labels to the (possibly subsampled) event nodes
    ev = [n.node_id for n in g.nodes if n.node_type == "event"]
    lab = dict(zip(ds.frame[ds.id_column].astype(str), ds.labels().to_numpy()))
    fam = dict(zip(ds.frame[ds.id_column].astype(str), ds.attack_families()))
    y = np.array([int(lab[e]) for e in ev])
    Xe = g.node_features
    n_ev = len(ev)
    # entity nodes carry no attributes: pad with zeros so the matrix covers all nodes
    X = np.zeros((g.n_nodes, Xe.shape[1]), dtype=float)
    X[:n_ev] = Xe
    return {"ds": ds, "graph": g, "X": X, "y": y, "event_rows": np.arange(n_ev),
            "event_ids": ev, "families": [fam[e] for e in ev],
            "feature_columns": list(cols), "fingerprint": fp,
            "rebalance": rebalance}


def ton_evaluate(y: np.ndarray, fused: np.ndarray) -> dict:
    n = len(fused)
    em = event_metrics(y, fused, fpr_budgets=())
    fair = {}
    benign = fused[y == 0]
    for b in FPR_BUDGETS:
        thr = float(np.quantile(benign, 1.0 - b)) if benign.size else float("inf")
        m = metrics_at_threshold(y.astype(bool), fused, thr)
        fair[f"{b:g}"] = {"requested_fpr": b, "actual_fpr": round(m["fpr"], 5),
                          "threshold": round(thr, 6),
                          "alerts": int(m["tp"] + m["fp"]),
                          "recall": round(m["recall"], 5),
                          "precision": round(m["precision"], 5),
                          "tp": m["tp"], "fp": m["fp"]}
    order = np.argsort(-fused)
    budget = {}
    for frac in FPR_BUDGETS:
        k = max(1, int(round(n * frac)))
        hit = int(y[order[:k]].sum())
        budget[f"{frac:g}"] = {"alerts": k, "true_positives": hit,
                               "recall": round(hit / max(1, int(y.sum())), 5),
                               "precision": round(hit / k, 5)}
    p = np.clip(fused, 0, 1)
    return {"roc_auc": em["roc_auc"], "pr_auc": em["pr_auc"],
            "fair_operating_points": fair, "equal_alert_budget": budget,
            "calibration": {"brier": round(brier_score(y, p), 6),
                            "ece": round(expected_calibration_error(y, p)["ece"], 6)}}


def cmd_ton(args) -> int:
    tc = ton_context(args.max_events, attack_rate=args.attack_rate)
    g, y = tc["graph"], tc["y"]
    print(f"\n=== TON_IoT bipartite — nodes={g.n_nodes} edges={g.n_edges} "
          f"events={len(y)} attacks={int(y.sum())} ({y.mean()*100:.1f}%)")
    if tc.get("rebalance"):
        print(f"    REBALANCED: {tc['rebalance']}")
    print(f"    node types: {g.summary()['node_types']}")
    print(f"    relations : {g.summary()['relation_types']}")
    print(f"    graph_sha256={fingerprint_graph(g).graph_sha256[:32]}")
    print(f"    G6 temporal: {g.notes['temporal_graph']}")
    assert not validate_graph(g), validate_graph(g)

    rows = []
    variants = [("G0_mlp_nograph", None), ("G1_gcn_identity", "identity"),
                ("G2_gcn_real", "real"), ("G3_gcn_random", "random"),
                ("G4_gcn_degpreserve", "degree")]
    for label, kind in variants:
        for seed in args.seeds:
            if kind is None:
                A, gu = None, g
            elif kind == "identity":
                A, gu = identity_adjacency(g), g
            elif kind == "real":
                A, gu = to_sparse_adjacency(g), g
            elif kind == "random":
                gu = C.random_rewire(g, seed=seed)
                A = to_sparse_adjacency(gu)
            else:
                gu = C.degree_preserving_rewire(g, seed=seed, swaps_per_edge=3)
                A = to_sparse_adjacency(gu)
            rows.append(_ton_run(tc, label, seed, A, gu, args.max_events))

    # G5 edge-type ablation
    for rel in g.relation_types:
        gc = C.ablate_edge_types(g, remove=(rel,))
        if gc.n_edges == 0:
            continue
        for seed in args.seeds[:3]:
            rows.append(_ton_run(tc, f"G5_no_{rel}", seed,
                                 to_sparse_adjacency(gc), gc, args.max_events))

    out = OUT / "summary_ton.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {out}\n")
    return 0


def _ton_run(tc, label, seed, A, gused, max_events) -> dict:  # noqa: C901
    gfp = fingerprint_graph(gused).to_dict()
    ident = {"git_revision": git_provenance(_REPO_ROOT)["revision"],
             "dataset": "ton_iot.network", "arm": label.split("_")[0], "label": label,
             "seed": seed, "graph_sha256": gfp["graph_sha256"],
             "edge_sha256": gfp["edge_sha256"], "n_nodes": gfp["n_nodes"],
             "n_edges": gfp["n_edges"], "max_events": max_events,
             "rebalance": tc.get("rebalance"),
             "n_features": int(tc["X"].shape[1]), "tag": "ton"}
    key = sha256_json(ident)[:16]
    path = RUNS / f"ton_{label}_s{seed}_{key}.json"
    if path.exists():
        d = json.loads(path.read_text())
        _ton_row(d)
        return d
    cfg = GCNConfig(n_features=tc["X"].shape[1], hidden=64, latent=32,
                    use_graph=A is not None)
    res = train_and_score(tc["X"], A, cfg, GCNTrainConfig(seed=seed, epochs=200),
                          score_rows=tc["event_rows"])
    fused = pct(res["error"])
    doc = {"identity": ident,
           "provenance": {"libraries": library_versions(),
                          "graph_config": gused.config,
                          "dataset_fingerprint": tc["fingerprint"]},
           "metrics": ton_evaluate(tc["y"], fused),
           "efficiency": res["efficiency"]}
    RUNS.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, default=str))
    _ton_row(doc)
    return doc


def _ton_row(d: dict) -> None:
    i, m = d["identity"], d["metrics"]
    f1 = m["fair_operating_points"]["0.01"]
    print(f"    {i['label']:<22} seed={i['seed']:<5} ROC={m['roc_auc']:.4f} "
          f"PR={m['pr_auc']:.4f} fairR@1%={f1['recall']:.3f} "
          f"P@1%={f1['precision']:.3f} E={i['n_edges']}")

if __name__ == "__main__":
    raise SystemExit(main())
