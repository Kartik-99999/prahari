#!/usr/bin/env python3
"""Ablation: does the GRAPH earn its place, or is a plain autoencoder enough?

Arms (all hybrid-blended with the frozen baseline at w=0.5, mean of N seeds):
  baseline        FROZEN PageRank-lift fusion
  gcn a=0.7       GCN encoder, attribute + structure reconstruction
  gcn a=1.0       GCN encoder, ATTRIBUTE reconstruction only (graph still
                  propagates features through the convolution)
  mlp a=1.0       identity adjacency => NO graph anywhere. A plain deep
                  autoencoder on the same node attributes. The control.

If `mlp` matches `gcn`, the "graph" in graph-neural-network is doing nothing and
we should not pay for it.

Usage:  python ablation.py s2 [--seeds 42,1,7,13,2024]
"""

from __future__ import annotations

import argparse
import json
import statistics as stats

import numpy as np
import torch

import gnn as G
from gnn import dominant_score, pct, train_dominant
from harness import Scenario, baseline_fusion

_ORIG_ADJ = G.normalized_adjacency


def identity_adj(graph, event_ids):
    """Self-loops only: the GCN degenerates to a plain MLP autoencoder."""
    n = len(event_ids)
    i = torch.arange(n)
    return torch.sparse_coo_tensor(
        torch.stack([i, i]), torch.ones(n), (n, n)
    ).coalesce()


ARMS = [
    ("gcn  a=0.7 (attr+struct)", _ORIG_ADJ, 0.7),
    ("gcn  a=1.0 (attr only)", _ORIG_ADJ, 1.0),
    ("mlp  a=1.0 (NO graph)", identity_adj, 1.0),
]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("scenario", nargs="?", default="s2")
    ap.add_argument("--seeds", default="42,1,7,13,2024")
    ap.add_argument("--w", type=float, default=0.5)
    ap.add_argument("--epochs", type=int, default=300)
    ap.add_argument("--json", default="")
    args = ap.parse_args()

    seeds = [int(s) for s in args.seeds.split(",")]
    sc = Scenario(args.scenario)
    X, _ = sc.feature_matrix()
    Xh = np.column_stack([X, sc.anomaly])
    base = baseline_fusion(sc)
    b = sc.evaluate(base, "baseline")

    print(f"\n=== {sc.label} — graph ablation (hybrid w={args.w}, "
          f"{len(seeds)} seeds) ===\n")
    hdr = f"  {'arm':<26}{'recall':>12}{'prec':>8}{'ROC':>8}{'top_size':>10}{'SD':>6}"
    print(hdr)
    print("  " + "-" * (len(hdr) - 2))
    n_mal = b["n_malicious"]
    base_rec = f"{b['top_recall_n']}/{n_mal}"
    print(f"  {'baseline (PR lift)':<26}{base_rec:>12}"
          f"{b['top_precision']:>8.3f}{b['fused_roc']:>8.3f}"
          f"{b['top_n_events']:>10}{'-':>6}")

    out = {"scenario": args.scenario, "baseline": b, "arms": []}
    for label, adj, alpha in ARMS:
        G.normalized_adjacency = adj
        runs = []
        for seed in seeds:
            r = train_dominant(
                Xh, sc.graph, sc.event_ids, alpha=alpha,
                epochs=args.epochs, seed=seed,
            )
            fused = pct(args.w * pct(dominant_score(r)) + (1 - args.w) * pct(base))
            runs.append(sc.evaluate(fused, label))
        G.normalized_adjacency = _ORIG_ADJ

        rec = [r["top_recall_n"] for r in runs]
        m = lambda k: stats.mean([r[k] for r in runs])  # noqa: E731
        sd = stats.pstdev(rec) if len(rec) > 1 else 0.0
        rec_str = f"{stats.mean(rec):.1f}/{n_mal}"
        print(f"  {label:<26}{rec_str:>12}"
              f"{m('top_precision'):>8.3f}{m('fused_roc'):>8.3f}"
              f"{m('top_n_events'):>10.0f}{sd:>6.2f}")
        out["arms"].append({"arm": label, "alpha": alpha, "runs": runs})

    print()
    if args.json:
        with open(args.json, "w") as f:
            json.dump(out, f, indent=2)
        print(f"  wrote {args.json}\n")


if __name__ == "__main__":
    main()
