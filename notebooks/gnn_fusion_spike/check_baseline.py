#!/usr/bin/env python3
"""Gate: reproduce the PUBLISHED baseline numbers before comparing anything.

Runs the frozen PageRank-lift fusion through the frozen incident assembly and
prints the metrics next to what RESULTS.md claims. If these don't match, the
spike's comparison is meaningless and we stop.

Usage:  python check_baseline.py s1|s2|ot
"""

from __future__ import annotations

import sys

from harness import Scenario, baseline_fusion, print_table

PUBLISHED = {
    "s1": "top-incident recall 13/13, precision 0.217",
    "s2": "insider fusion recall 31/45 (0.69), campaign consolidated to 1 incident",
    "ot": "held-out OT scenario",
}


def main() -> None:
    name = sys.argv[1] if len(sys.argv) > 1 else "s2"
    sc = Scenario(name)
    print(f"\n=== {sc.label} ===")
    print(f"  events            : {len(sc.df)}")
    print(f"  malicious (gt)    : {len(sc.malicious)}")
    print(f"  graph             : {sc.graph.number_of_nodes()} nodes, "
          f"{sc.graph.number_of_edges()} edges")
    print(f"  anchor fraction   : {sc.anchor_fraction:.3f} -> {sc.fusion_mode} mode")
    print(f"  published         : {PUBLISHED[name]}\n")

    fused = baseline_fusion(sc)
    row = sc.evaluate(fused, "baseline (PageRank lift)")
    print_table([row])
    print()


if __name__ == "__main__":
    main()
