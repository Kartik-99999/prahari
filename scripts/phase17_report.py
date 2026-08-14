#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 17 — the final consolidated report.

  python scripts/phase17_report.py   # print + write experiments/phase17/final_report.json

Assembles the matrices Phase 17 must deliver — production configuration,
research-vs-production components, final claims, security residual risks and the
release verdict — from the phase artefacts. It DERIVES nothing new and RE-RUNS
nothing: every row traces to a phase that already produced it, and no claim is
upgraded because the project is being packaged.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.research.release import audit as AUD  # noqa: E402
from packages.research.release import config as CFG  # noqa: E402

OUT = _REPO_ROOT / "experiments" / "phase17"

#: The final claim matrix. `status` is EVIDENCE, not ambition.
CLAIM_MATRIX = [
    ("detector reproducibility", "Phase 0: 28 claims re-derivable", "-",
     "SUPPORTED", "repository", "-", "ship"),
    ("detector generalization", "Phase 11: HAI ROC-AUC 0.871, PR 17x baseline",
     "TIER 1", "SUPPORTED", "one OT HIL capture", "no TIER 3 data", "ship"),
    ("calibration transfer", "Phase 11: realised FPR 0.45x-1.33x of requested",
     "TIER 2", "REFUTED", "CIC, HAI", "-", "set the operating point locally"),
    ("deterministic assembly", "Phases 8-16", "TIER 0", "SUPPORTED",
     "synthetic", "-", "ship"),
    ("label isolation", "Phases 12-16", "TIER 0", "SUPPORTED", "all", "-", "ship"),
    ("provenance and audit", "Phase 15: 15/15 manifests traceable", "TIER 0",
     "SUPPORTED", "all", "-", "ship"),
    ("MAX_SPAN enforcement", "Phases 8, 15, 16", "TIER 0", "SUPPORTED",
     "all", "-", "ship (C1 ON)"),
    ("C1 temporal integrity", "Phase 8: 69.7/73.6/88.6d violations removed",
     "TIER 0", "SUPPORTED", "synthetic", "MIN_EVENTS stranding", "ship with M2"),
    ("C1 external generalization", "no corpus exists", "-", "UNVERIFIED",
     "-", "PUBLIC_INCIDENT_CORPUS_UNAVAILABLE", "do not claim"),
    ("shared-infrastructure separation", "Phases 9-10: 44 edges, 100% one host",
     "TIER 0", "SUPPORTED", "synthetic", "no arm Pareto-dominates", "opt-in only"),
    ("E-ACTOR-INFRA multi-actor safety", "Phase 14: B and C identical at input",
     "TIER 0", "REFUTED", "synthetic", "information limit", "keep OFF"),
    ("E-ACTOR-INFRA generalization", "no actor-labelled corpus", "-",
     "UNVERIFIED", "-", "no corpus", "keep OFF"),
    ("sparse evidence retention", "Phase 16: EVIDENCE_LOSS 4->0, FALSE_LINKAGE +0",
     "TIER 0", "SUPPORTED", "synthetic", "bounds not optimised", "ship M2"),
    ("adversarial determinism", "Phase 15: 2265 checks, 0 structural failures",
     "TIER 0", "SUPPORTED", "25 attacks x 5 targets x 3 arms", "-", "ship"),
    ("security invariants S1-S16", "Phases 15-16", "TIER 0", "SUPPORTED",
     "all", "-", "ship"),
    ("fusion benefit", "Phases 5-7: zero weak signals, delta-TP = 0", "TIER 0",
     "REFUTED", "all scenarios", "-", "OFF"),
    ("anomaly-lift benefit", "Phase 5: buries 69/87/100% of malicious events",
     "TIER 0", "REFUTED", "all scenarios", "-", "RETIRED (Phase 18)"),
    ("temporal deep-learning benefit", "Phase 2: ordering unused", "TIER 0",
     "REFUTED", "3 datasets", "-", "OFF"),
    ("GNN production benefit", "Phases 3-4: zero-param statistic beat the GCN",
     "TIER 0", "REFUTED", "4 domains", "-", "OFF"),
    ("OT topology generalization", "HAI has no entity structure", "-",
     "UNVERIFIED", "-", "no external topology corpus", "do not claim"),
    ("independent assembly validation", "Phases 11-14", "-", "BLOCKED",
     "-", "every real corpus fails the capabilities", "do not claim"),
    ("baseline-v2 promotion", "requires external assembly validation", "-",
     "NOT_JUSTIFIED", "-", "-", "do not promote"),
]

CLAIM_COLUMNS = ("claim", "evidence", "tier", "status", "scope",
                 "limitation", "production_implication")

#: Residual security risks carried into the freeze.
RESIDUAL_RISKS = [
    ("SEC-01", "sparse-attack evidence loss (100% under every arm)", "HIGH",
     "RESOLVED", "M2 evidence layer; EVIDENCE_LOSS 4->0, FALSE_LINKAGE +0"),
    ("SEC-02", "E-ACTOR-INFRA is information-theoretically ambiguous", "MEDIUM",
     "ACCEPTED", "keep OFF; enable only with an authoritative linkage source"),
    ("SEC-03", "entity spoofing (unauthenticated identifiers)", "MEDIUM",
     "ACCEPTED", "trust boundary; authenticate telemetry upstream"),
    ("SEC-04", "density amplification (quadratic, exponent 1.887)", "MEDIUM",
     "OPEN", "bound batches by density; monitor runtime and peak memory"),
    ("SEC-05", "benign bridging within MAX_SPAN", "LOW",
     "ACCEPTED", "C1 bounds the span; the merge audit records the rule"),
    ("REL-01", "shipped selector used REJECTED anomaly-lift fused_score", "HIGH",
     "RESOLVED", "Phase 18: production selects raw UEBA; run_fusion unreachable; "
     "frozen regression identical on all 8 corpora"),
]

RISK_COLUMNS = ("id", "risk", "severity", "status", "mitigation")

#: Measured scale. Absent numbers stay absent.
SCALE = [
    (1_000, 50, 0.29, 0.0115), (5_000, 5, 80.8, 2.88), (10_000, 10, 172.0, 5.76),
]
SCALE_UNTESTED = ("100000", "1000000")


def _table(cols, rows) -> str:
    w = [max([len(str(c))] + [len(str(r[i])) for r in rows])
         for i, c in enumerate(cols)]
    out = ["  " + "  ".join(str(c).ljust(w[i]) for i, c in enumerate(cols)),
           "  " + "  ".join("-" * w[i] for i in range(len(cols)))]
    for r in rows:
        out.append("  " + "  ".join(str(v).ljust(w[i]) for i, v in enumerate(r)))
    return "\n".join(out)


def claim_summary() -> dict:
    s: dict = {}
    for row in CLAIM_MATRIX:
        s[row[3]] = s.get(row[3], 0) + 1
    return s


def build() -> dict:
    a = AUD.audit()
    cfg = CFG.production_config()
    status_path = OUT / "release_status.json"
    rel = json.loads(status_path.read_text()) if status_path.exists() else {}
    return {
        "production_config_sha256": CFG.config_hash(),
        "parameters": CFG.verify_parameters(),
        "component_matrix": cfg["component_matrix"],
        "claim_matrix": [dict(zip(CLAIM_COLUMNS, r)) for r in CLAIM_MATRIX],
        "claim_summary": claim_summary(),
        "residual_risks": [dict(zip(RISK_COLUMNS, r)) for r in RESIDUAL_RISKS],
        "measured_scale": [{"events": e, "hosts": h, "seconds": s, "peak_gb": g}
                           for e, h, s, g in SCALE],
        "scale_untested": list(SCALE_UNTESTED),
        "not_claimed": cfg["not_claimed"],
        "findings": a["findings"],
        "release_status": rel.get("release_status", a["release_status"]),
        "architecture_status": rel.get("architecture_status",
                                       "ARCHITECTURE_FROZEN_WITH_BLOCKER"),
        "next_action": (a["findings"][0]["corrective_action"]
                        if a["findings"] else None),
    }


def main() -> int:
    d = build()
    print("\n  PRAHARÍ SENTINEL — FINAL REPORT (Phase 17)")
    print(f"  production config sha256 : {d['production_config_sha256']}")
    print(f"  declared == live         : {d['parameters']['match']}")

    print("\n  FINAL CLAIM MATRIX\n")
    print(_table(("claim", "tier", "status", "production implication"),
                 [(r["claim"], r["tier"], r["status"], r["production_implication"])
                  for r in d["claim_matrix"]]))
    print("\n  summary: " + " · ".join(f"{k} {v}"
                                       for k, v in sorted(d["claim_summary"].items())))

    print("\n  SECURITY RESIDUAL RISKS\n")
    print(_table(("id", "severity", "status", "risk"),
                 [(r["id"], r["severity"], r["status"], r["risk"])
                  for r in d["residual_risks"]]))

    print("\n  MEASURED SCALE (no claim beyond the tested maximum)\n")
    print(_table(("events", "hosts", "seconds", "peak GB"),
                 [(r["events"], r["hosts"], r["seconds"], r["peak_gb"])
                  for r in d["measured_scale"]]))
    print(f"  untested: {', '.join(d['scale_untested'])} events "
          f"-> PERFORMANCE_TEST_UNAVAILABLE")

    print("\n  NOT CLAIMED")
    for n in d["not_claimed"]:
        print(f"    - {n}")

    print(f"\n  RELEASE STATUS      : {d['release_status']}")
    print(f"  ARCHITECTURE STATUS : {d['architecture_status']}")
    if d["next_action"]:
        print(f"  SINGLE NEXT ACTION  : {d['next_action']}")

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "final_report.json").write_text(json.dumps(d, indent=2, default=str))
    print(f"\n  wrote {OUT/'final_report.json'}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
