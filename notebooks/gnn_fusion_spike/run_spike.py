#!/usr/bin/env python3
"""Run the fusion arms on one scenario and print a comparison table.

Arms
  baseline  : FROZEN production fusion (personalized/uniform PageRank lift)
  dominant  : DOMINANT attributed graph autoencoder, reconstruction error only
  hybrid    : rank-average of the two (augment, don't replace)

Usage:  python run_spike.py s2 [--epochs 300] [--alpha 0.7] [--w 0.5]
"""

from __future__ import annotations

import argparse
import json

import numpy as np

from gnn import dominant_score, pct, train_dominant
from harness import Scenario, baseline_fusion, print_table


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("scenario", nargs="?", default="s2")
    ap.add_argument("--epochs", type=int, default=300)
    ap.add_argument("--alpha", type=float, default=0.7, help="attr vs struct weight")
    ap.add_argument("--w", type=float, default=0.5, help="hybrid weight on GNN")
    ap.add_argument("--hidden", type=int, default=64)
    ap.add_argument("--emb", type=int, default=32)
    ap.add_argument("--lr", type=float, default=5e-3)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--json", type=str, default="")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    sc = Scenario(args.scenario)
    X, cols = sc.feature_matrix()
    print(f"\n=== {sc.label} ===")
    print(f"  events {len(sc.df)} | malicious {len(sc.malicious)} | "
          f"edges {sc.graph.number_of_edges()} | mode {sc.fusion_mode}")
    print(f"  node attributes ({len(cols)}): {cols}")
    print(f"  hyperparams: epochs={args.epochs} alpha={args.alpha} "
          f"hidden={args.hidden} emb={args.emb} lr={args.lr} seed={args.seed}\n")

    rows = []

    base = baseline_fusion(sc)
    rows.append(sc.evaluate(base, "baseline (PR lift)"))

    def fit(features: np.ndarray) -> np.ndarray:
        res = train_dominant(
            features,
            sc.graph,
            sc.event_ids,
            alpha=args.alpha,
            epochs=args.epochs,
            lr=args.lr,
            d_hidden=args.hidden,
            d_emb=args.emb,
            seed=args.seed,
            verbose=args.verbose,
        )
        return dominant_score(res)

    # Arm A: behavioural features only (the GNN never sees the UEBA score).
    gnn = fit(X)
    rows.append(sc.evaluate(gnn, "dominant (feat only)"))

    # Arm B: features + the UEBA anomaly_score as an extra node attribute.
    # NOT a label — it is the same unsupervised model output the FROZEN fusion
    # already consumes as its PageRank teleport vector, so this is the like-for-
    # like comparison: both methods get the same information.
    Xh = np.column_stack([X, sc.anomaly])
    gnn_h = fit(Xh)
    rows.append(sc.evaluate(gnn_h, "dominant + heat"))

    rows.append(
        sc.evaluate(pct(args.w * pct(gnn) + (1 - args.w) * pct(base)),
                    f"hybrid feat (w={args.w})")
    )
    rows.append(
        sc.evaluate(pct(args.w * pct(gnn_h) + (1 - args.w) * pct(base)),
                    f"hybrid heat (w={args.w})")
    )

    print_table(rows)
    print()

    if args.json:
        with open(args.json, "w") as f:
            json.dump({"scenario": args.scenario, "cols": cols,
                       "hyperparams": vars(args), "rows": rows}, f, indent=2)
        print(f"  wrote {args.json}\n")


if __name__ == "__main__":
    main()
