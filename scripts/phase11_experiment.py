#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 11 — independent external validation.

  python scripts/phase11_experiment.py declare      # freeze config BEFORE evaluating
  python scripts/phase11_experiment.py compat       # TABLES 1-2, 7, 15
  python scripts/phase11_experiment.py detect       # TABLES 4, 11 (+ 9, 10)
  python scripts/phase11_experiment.py regress      # TABLE 3 in-domain A/B/C regression

This is a GENERALIZATION GATE. Nothing here selects a threshold, a policy or a
preprocessing step; every configuration is frozen and hashed by `declare`, and
the evaluation consumes that manifest.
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

from packages.datasets.contract import DatasetStatus  # noqa: E402
from packages.datasets.fingerprint import sha256_json  # noqa: E402
from packages.datasets.protocol import run_unsupervised_benchmark  # noqa: E402
from packages.datasets.registry import build_registry, load_lock, resolve_status  # noqa: E402
from packages.evaluation.provenance import git_provenance, library_versions  # noqa: E402
from packages.research.validation import calibration as CAL  # noqa: E402
from packages.research.validation import compatibility as COMPAT  # noqa: E402

OUT = _REPO_ROOT / "experiments" / "phase11"

#: Independence tiers (§C). PRAHARÍ's own `ot` scenario is NOT in EXTERNAL_OT.
EXTERNAL_IT = ("cicids2017.ddos", "cicids2017.portscan", "ton_iot.network")
EXTERNAL_OT = ("hai.21_03",)
EXTERNAL = EXTERNAL_IT + EXTERNAL_OT

TAU = 0.90          # frozen event-selection budget
MASK_SEEDS = (42, 1, 7, 13, 2024)
MASK_FRACTIONS = (0.05, 0.10, 0.25, 0.50)
PREVALENCE_RATES = (0.01, 0.05, 0.10, 0.25)


def frozen_config() -> dict:
    """Everything that must not move during external evaluation (§E)."""
    from services.graph import fuse as F
    from services.graph import incidents as INC
    from packages.research.assembly import invariants as INV
    from packages.research.assembly.stage1 import edges as S1

    return {
        "TAU_event_selection": INC.TAU,
        "CAMPAIGN_WINDOW_days": INC.CAMPAIGN_WINDOW.days,
        "KEY_KINDS": sorted(INC.KEY_KINDS),
        "MIN_EVENTS": INC.MIN_EVENTS,
        "incident_score_weights": {"W_HOSTS": INC.W_HOSTS, "W_EXTDST": INC.W_EXTDST,
                                   "W_LATERAL": INC.W_LATERAL, "W_SPAN": INC.W_SPAN,
                                   "ANOM_BASELINE": INC.ANOM_BASELINE},
        "similarity_WINDOW_hours": F.WINDOW.total_seconds() / 3600,
        "DECAY_TAU_HOURS": F.DECAY_TAU_HOURS,
        "MAX_ENTITY_EVENTS": F.MAX_ENTITY_EVENTS,
        "GRAPH_KINDS": sorted(F.GRAPH_KINDS),
        "PR_ALPHA": F.PR_ALPHA,
        "C1_contract": INV.MAX_SPAN,
        "C1_semantics": "max(ts) - min(ts) <= CAMPAIGN_WINDOW, inclusive, on the UNION",
        "E_ACTOR_INFRA_rule": S1.ACTOR_INFRA,
        "E_ACTOR_INFRA_applied_at": ["OP1", "OP3"],
        "E_ACTOR_INFRA_default": "OFF (opt-in policy, per Phase 10)",
        "UNKNOWN_ACTOR_TOKENS": sorted(S1.UNKNOWN_ACTOR_TOKENS),
        "external_budget_tau": TAU,
    }


def cmd_declare(args) -> int:
    cfg = frozen_config()
    man = {
        "phase": 11,
        "declared_at_revision": git_provenance(_REPO_ROOT)["revision"],
        "purpose": ("generalization gate: do the in-domain conclusions survive on "
                    "independent data and under distribution shift?"),
        "frozen_config": cfg,
        "frozen_config_sha256": sha256_json(cfg),
        "independence_tiers": {
            "IN_DOMAIN": ["s1", "s2", "ot", "MC1..MC4", "MC8"],
            "EXTERNAL_IT": list(EXTERNAL_IT),
            "EXTERNAL_OT": list(EXTERNAL_OT),
        },
        "independence_note": ("PRAHARÍ's own `ot` scenario is IN_DOMAIN, not "
                              "EXTERNAL_OT. A dataset from the same generator is "
                              "not independent validation."),
        "masking": {"fractions": list(MASK_FRACTIONS), "seeds": list(MASK_SEEDS),
                    "mechanism": "uniform, label-independent"},
        "prevalence_rates": list(PREVALENCE_RATES),
        "no_test_time_selection": True,
        "libraries": library_versions(),
    }
    OUT.mkdir(parents=True, exist_ok=True)
    p = OUT / "phase11_selection_manifest.json"
    p.write_text(json.dumps(man, indent=2, default=str))
    print(f"\n  FROZEN before external evaluation -> {p}")
    print(f"  config sha256 : {man['frozen_config_sha256']}")
    print(f"  TAU={cfg['TAU_event_selection']}  C1={cfg['C1_contract']}  "
          f"E-ACTOR-INFRA default={cfg['E_ACTOR_INFRA_default']}")
    print(f"  EXTERNAL_IT   : {list(EXTERNAL_IT)}")
    print(f"  EXTERNAL_OT   : {list(EXTERNAL_OT)}\n")
    return 0


def cmd_compat(args) -> int:
    """TABLES 1, 2, 7, 15 — provenance, capability gating, failure classes."""
    reg = build_registry()
    lock = load_lock()
    rows = {}
    print(f"\n  {'dataset':<24}{'status':<22}{'rows':>9}{'ts':>4}{'ent':>5}"
          f"{'endp':>6}{'actor':>7}{'label':>7}")
    for name in EXTERNAL:
        ad = reg[name]
        st = resolve_status(ad, lock, deep=False)
        entry = {"tier": "EXTERNAL_OT" if name in EXTERNAL_OT else "EXTERNAL_IT",
                 "dataset_status": st["status"],
                 "fingerprint_match": st["status"] == DatasetStatus.AVAILABLE_MATCHED.value,
                 "lock": {k: v for k, v in (lock.get(name) or {}).items()
                          if k.endswith("sha256")}}
        if st["status"] == DatasetStatus.MISSING.value:
            entry["capabilities"] = "UNAVAILABLE — raw artifacts absent"
            rows[name] = entry
            print(f"  {name:<24}{st['status']:<22}{'-':>9}")
            continue
        ds = ad.build()
        a = COMPAT.assess(ds)
        c = a["field_census"]
        entry.update(a)
        entry["n_rows"] = int(len(ds.frame))
        rows[name] = entry
        print(f"  {name:<24}{st['status']:<22}{len(ds.frame):>9}"
              f"{('Y' if c['timestamp'] else '-'):>4}"
              f"{('Y' if c['entity'] else '-'):>5}"
              f"{('Y' if (c['endpoint_src'] or c['endpoint_dst']) else '-'):>6}"
              f"{('Y' if COMPAT.has_actor(c) else '-'):>7}"
              f"{('Y' if c['label'] else '-'):>7}")

    print(f"\n  {'dataset':<24}{'capability':<22}{'status':<22}reason")
    failures = {}
    for name, e in rows.items():
        if not isinstance(e.get("capabilities"), list):
            continue
        for cap in e["capabilities"]:
            f = COMPAT.classify_failure(cap["capability"], cap["status"])
            if f:
                failures.setdefault(f, []).append(f"{name}:{cap['capability']}")
            print(f"  {name:<24}{cap['capability']:<22}{cap['status']:<22}"
                  f"{cap['reason'][:66]}")

    assembly_ok = [n for n, e in rows.items()
                   if e.get("assembly_validation") == COMPAT.SUPPORTED]
    verdict = {
        "external_assembly_validation": (
            "SUPPORTED" if assembly_ok else "EXTERNAL_ASSEMBLY_VALIDATION_UNAVAILABLE"),
        "datasets_supporting_assembly": assembly_ok,
        "independent_ot_topology_validation": (
            "SUPPORTED" if any(rows[n].get("assembly_validation") == COMPAT.SUPPORTED
                               for n in EXTERNAL_OT if n in rows)
            else "INDEPENDENT_OT_TOPOLOGY_VALIDATION_UNAVAILABLE"),
        "failure_classes": {k: sorted(v) for k, v in sorted(failures.items())},
        "failure_class_meanings": COMPAT.FAILURE_CLASSES,
    }
    print(f"\n  EXTERNAL ASSEMBLY VALIDATION: {verdict['external_assembly_validation']}")
    print(f"  INDEPENDENT OT TOPOLOGY     : "
          f"{verdict['independent_ot_topology_validation']}")
    for k, v in verdict["failure_classes"].items():
        print(f"    {k} ({COMPAT.FAILURE_CLASSES[k][:52]}): {len(v)} capability(ies)")

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "compatibility.json").write_text(json.dumps(
        {"datasets": rows, "verdict": verdict}, indent=2, default=str))
    print(f"\n  wrote {OUT/'compatibility.json'}\n")
    return 0


def cmd_detect(args) -> int:
    """TABLES 4, 9, 10, 11 — external DETECTOR validation under the frozen budget."""
    reg = build_registry()
    lock = load_lock()
    rows = {}
    for name in EXTERNAL:
        ad = reg[name]
        st = resolve_status(ad, lock, deep=False)
        if st["status"] != DatasetStatus.AVAILABLE_MATCHED.value:
            rows[name] = {"blocked": True, "status": st["status"],
                          "explanation": st.get("explanation", "")}
            print(f"\n=== {name}: BLOCKED ({st['status']}) — refusing to emit a metric")
            continue
        ds = ad.build()
        try:
            bench = run_unsupervised_benchmark(ds, ds.split)
            scores, labels = _test_scores(ds)
        except Exception as exc:
            # A dataset that the FROZEN protocol cannot consume is a corpus /
            # adapter limitation, not a detector result. It is recorded with its
            # exact cause rather than rescued by inventing preprocessing here —
            # choosing an encoding after seeing external data would be exactly
            # the test-time selection this phase forbids.
            rows[name] = {"blocked": True, "status": "PROTOCOL_INCOMPATIBLE",
                          "error_type": type(exc).__name__, "error": str(exc)[:200],
                          "failure_class": "F5",
                          "explanation": (
                              "the frozen unsupervised protocol requires a numeric "
                              "model matrix; this adapter declares feature columns "
                              "it does not encode")}
            print(f"\n=== {name}: PROTOCOL_INCOMPATIBLE (F5)")
            print(f"    {type(exc).__name__}: {str(exc)[:120]}")
            print(f"    recorded as a corpus/adapter limitation, not a detector result")
            continue

        cal = CAL.calibration_transfer(scores, labels, TAU)
        rank = CAL.ranking_quality(scores, labels)
        prev = CAL.prevalence_sweep(scores, labels, TAU, PREVALENCE_RATES)
        mask = CAL.masking_curve(scores, labels, TAU, MASK_FRACTIONS, MASK_SEEDS)
        rows[name] = {"blocked": False,
                      "tier": "EXTERNAL_OT" if name in EXTERNAL_OT else "EXTERNAL_IT",
                      "benchmark_roc_auc": bench.get("roc_auc"),
                      "ranking": rank, "calibration": cal,
                      "prevalence_sweep": prev, "masking": mask}
        print(f"\n=== {name}  ({rows[name]['tier']})")
        print(f"    events={cal['n_events']} malicious={cal['n_malicious']} "
              f"prevalence={cal['prevalence']:.4f}")
        print(f"    ranking : ROC-AUC={rank['roc_auc']} PR-AUC={rank['pr_auc']} "
              f"(baseline PR={rank['baseline_pr']})")
        print(f"    budget  : requested={cal['requested_budget_fraction']:.3f} "
              f"realised={cal['realised_budget_fraction']:.3f} "
              f"selected={cal['selected_events']}")
        print(f"    CALIBRATION: requested FPR={cal['requested_fpr']:.4f}  "
              f"ACTUAL FPR={cal['actual_fpr']}  "
              f"ratio={cal['fpr_ratio_actual_over_requested']}")
        print(f"    at budget : precision={cal['precision_at_budget']:.4f} "
              f"recall={cal['recall_at_budget']:.4f} "
              f"ceiling={cal['recall_ceiling_from_budget']:.4f}")
        print(f"    -> {cal['interpretation']}")
        print(f"    masking recall: " + "  ".join(
            f"{k}:{v['recall_mean']:.3f}±{v['recall_sd']:.3f}"
            for k, v in mask.items()))

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "detection.json").write_text(json.dumps(rows, indent=2, default=str))
    print(f"\n  wrote {OUT/'detection.json'}\n")
    return 0


def _test_scores(ds):
    """Frozen protocol scores on the TEST split, recomputed deterministically."""
    from packages.datasets.protocol import SEED, _build_scorer

    frame = ds.frame
    pos = {rid: i for i, rid in enumerate(frame[ds.id_column].astype(str))}

    def rows(name):
        return np.array([pos[r] for r in ds.split.index_of(name) if r in pos],
                        dtype=int)

    itr, ival, ite = rows("train"), rows("val"), rows("test")
    X = ds.model_matrix().to_numpy(dtype=float)
    y = ds.labels().to_numpy().astype(int)
    scorer, _sel = _build_scorer(X[itr][y[itr] == 0], X[ival], y[ival], SEED)
    return scorer(X[ite]), y[ite]


def cmd_regress(args) -> int:
    """TABLE 3 — in-domain A/B/C regression against Phase 10 (external UNAVAILABLE)."""
    p10 = _REPO_ROOT / "experiments" / "phase10" / "arms.json"
    if not p10.exists():
        print("  phase10/arms.json missing — run Phase 10 first")
        return 1
    prev = json.loads(p10.read_text())
    by = {}
    for r in prev:
        by.setdefault(r["identity"]["scenario"], {})[r["identity"]["arm"]] = r
    print(f"\n  in-domain A/B/C equality carried forward from Phase 10")
    print(f"  {'scenario':<36}{'arms':>6}{'detection identical':>22}")
    out = {}
    for scen, arms in by.items():
        fps = {a: r["identity"]["input_fingerprints"] for a, r in arms.items()}
        base = next(iter(fps.values()))
        same = all(f == base for f in fps.values())
        out[scen] = {"arms": sorted(arms), "detection_identical": same,
                     "fingerprints": base}
        print(f"  {scen:<36}{len(arms):>6}{str(same):>22}")
    print(f"\n  EXTERNAL A/B/C comparison: UNAVAILABLE — no external dataset "
          f"supports assembly (see compatibility.json)")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "regression.json").write_text(json.dumps(
        {"in_domain": out,
         "external": {"status": "EXTERNAL_ASSEMBLY_VALIDATION_UNAVAILABLE",
                      "reason": "no external dataset declares timestamps + "
                                "entities + actors + campaign ids"}},
        indent=2, default=str))
    print(f"  wrote {OUT/'regression.json'}\n")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="SENTINEL Phase 11.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for n, fn in (("declare", cmd_declare), ("compat", cmd_compat),
                  ("detect", cmd_detect), ("regress", cmd_regress)):
        p = sub.add_parser(n)
        p.set_defaults(fn=fn)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
