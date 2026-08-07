#!/usr/bin/env python3
"""Seed stability + blend-weight sensitivity for the hybrid arm.

Two questions a single lucky run cannot answer:
  1. Is the gain STABLE across random seeds, or did we sample a good init?
  2. How sensitive is it to the blend weight w? (w=0.5 was chosen a priori as
     an equal-weight blend; this sweep is SENSITIVITY, not selection.)

Usage:  python stability.py s2 [--seeds 42,1,7,13,2024] [--ws 0.25,0.5,0.75]
"""

from __future__ import annotations

import argparse
import json
import statistics as stats

import numpy as np

from gnn import dominant_score, pct, train_dominant
from harness import Scenario, baseline_fusion


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("scenario", nargs="?", default="s2")
    ap.add_argument("--seeds", default="42,1,7,13,2024")
    ap.add_argument("--ws", default="0.25,0.5,0.75")
    ap.add_argument("--epochs", type=int, default=300)
    ap.add_argument("--alpha", type=float, default=0.7)
    ap.add_argument("--json", default="")
    args = ap.parse_args()

    seeds = [int(s) for s in args.seeds.split(",")]
    ws = [float(w) for w in args.ws.split(",")]

    sc = Scenario(args.scenario)
    X, _ = sc.feature_matrix()
    Xh = np.column_stack([X, sc.anomaly])
    base = baseline_fusion(sc)
    b = sc.evaluate(base, "baseline")

    print(f"\n=== {sc.label} — seed stability (hybrid heat) ===")
    print(f"  baseline: recall {b['top_recall_n']}/{b['n_malicious']} "
          f"({b['top_recall']:.3f})  precision {b['top_precision']:.3f}  "
          f"ROC {b['fused_roc']:.3f}\n")

    out = {"scenario": args.scenario, "baseline": b, "grid": []}
    print(f"  {'w':>6}{'seed':>8}{'recall':>10}{'recall_n':>10}"
          f"{'precision':>11}{'ROC':>8}{'incidents':>11}")
    print("  " + "-" * 54)
    for w in ws:
        per_w = []
        for seed in seeds:
            res = train_dominant(
                Xh, sc.graph, sc.event_ids,
                alpha=args.alpha, epochs=args.epochs, seed=seed,
            )
            g = dominant_score(res)
            fused = pct(w * pct(g) + (1 - w) * pct(base))
            r = sc.evaluate(fused, f"hybrid w={w} seed={seed}")
            r["w"], r["seed"] = w, seed
            per_w.append(r)
            out["grid"].append(r)
            print(f"  {w:>6.2f}{seed:>8}{r['top_recall']:>10.3f}"
                  f"{r['top_recall_n']:>10}{r['top_precision']:>11.3f}"
                  f"{r['fused_roc']:>8.3f}{r['incidents']:>11}")
        rec = [r["top_recall_n"] for r in per_w]
        roc = [r["fused_roc"] for r in per_w]
        print(f"  {'':>6}{'MEAN':>8}{stats.mean(rec)/b['n_malicious']:>10.3f}"
              f"{stats.mean(rec):>10.1f}"
              f"{stats.mean([r['top_precision'] for r in per_w]):>11.3f}"
              f"{stats.mean(roc):>8.3f}")
        sd = stats.pstdev(rec) if len(rec) > 1 else 0.0
        print(f"  {'':>6}{'SD':>8}{'':>10}{sd:>10.2f}\n")

    if args.json:
        with open(args.json, "w") as f:
            json.dump(out, f, indent=2)
        print(f"  wrote {args.json}")


if __name__ == "__main__":
    main()
