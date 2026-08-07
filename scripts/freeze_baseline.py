#!/usr/bin/env python3
"""PRAHARÍ SENTINEL — Phase 0: freeze the baseline.

Reads an immutable experiment manifest (experiments/*.yaml), re-derives every
declared claim through the FROZEN production code, compares each observation to
the published value within its declared tolerance, and writes a
provenance-stamped result manifest.

Exit codes:
  0  every active claim MATCHED (blocked experiments are reported, not fatal)
  1  at least one claim DRIFTED from its published value
  2  the manifest itself could not be run

Usage:
  python scripts/freeze_baseline.py
  python scripts/freeze_baseline.py --manifest experiments/baseline_v1.yaml
  python scripts/freeze_baseline.py --only fusion_scenario2 --verbose
  python scripts/freeze_baseline.py --out experiments/results/baseline_v1.json
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import traceback
from pathlib import Path

import yaml

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.evaluation import runners as R  # noqa: E402
from packages.evaluation.metrics import (  # noqa: E402
    Claim,
    ExperimentResult,
    check_claim,
)
from packages.evaluation.overlay import (  # noqa: E402
    OverlayViolation,
    apply_overlays,
    load_overlays,
)
from packages.evaluation.provenance import capture  # noqa: E402

GREEN, RED, YELLOW, DIM, RESET = "\033[32m", "\033[31m", "\033[33m", "\033[2m", "\033[0m"
MARK = {"MATCH": f"{GREEN}MATCH{RESET}", "DRIFT": f"{RED}DRIFT{RESET}",
        "BLOCKED": f"{YELLOW}BLOCKED{RESET}"}


def run_experiment(spec: dict, verbose: bool = False) -> ExperimentResult:
    eid = spec["id"]
    default_evidence = spec.get("evidence") or (
        "artifact_derived" if spec.get("artifact_derived") else "recomputed"
    )
    claims = [
        Claim(
            key=c["key"],
            published=float(c["published"]),
            tolerance=float(c.get("tolerance", 0.0)),
            unit=c.get("unit", ""),
            source=spec.get("source", ""),
            evidence=c.get("evidence", default_evidence),
        )
        for c in spec.get("claims", [])
    ]

    if spec.get("status") == "blocked":
        reason = " ".join(str(spec.get("blocked_reason", "declared blocked")).split())
        return ExperimentResult(
            experiment_id=eid,
            status="BLOCKED",
            blocked_reason=reason,
            claims=[check_claim(c, None, reason) for c in claims],
        )

    fn = getattr(R, spec["runner"], None)
    if fn is None:
        return ExperimentResult(
            experiment_id=eid, status="ERROR",
            blocked_reason=f"unknown runner '{spec['runner']}'",
            claims=[check_claim(c, None, "unknown runner") for c in claims],
        )

    t0 = time.time()
    try:
        metrics = fn(**spec.get("args", {}))
    except R.Blocked as e:
        reason = str(e)
        return ExperimentResult(
            experiment_id=eid, status="BLOCKED", blocked_reason=reason,
            duration_s=time.time() - t0,
            claims=[check_claim(c, None, reason) for c in claims],
        )
    except Exception as e:  # noqa: BLE001
        if verbose:
            traceback.print_exc()
        reason = f"{e.__class__.__name__}: {e}"
        return ExperimentResult(
            experiment_id=eid, status="ERROR", blocked_reason=reason,
            duration_s=time.time() - t0,
            claims=[check_claim(c, None, reason) for c in claims],
        )

    results = []
    for c in claims:
        obs = metrics.get(c.key)
        if obs is None:
            results.append(check_claim(c, None, f"runner did not emit '{c.key}'"))
        else:
            results.append(check_claim(c, float(obs)))

    status = "DRIFT" if any(r.status == "DRIFT" for r in results) else "OK"
    return ExperimentResult(
        experiment_id=eid, status=status, metrics=metrics,
        claims=results, duration_s=time.time() - t0,
    )


def main() -> int:
    ap = argparse.ArgumentParser(description="Freeze / verify the PRAHARÍ baseline.")
    ap.add_argument("--manifest", type=Path,
                    default=_REPO_ROOT / "experiments" / "baseline_v1.yaml")
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument(
        "--overlay", type=Path, nargs="*", default=None,
        help="additive overlays; default: experiments/baseline_v1_overlay.yaml",
    )
    ap.add_argument("--no-overlay", action="store_true")
    ap.add_argument("--only", nargs="*", default=None, help="experiment ids to run")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    if not args.manifest.exists():
        print(f"manifest not found: {args.manifest}", file=sys.stderr)
        return 2
    spec = yaml.safe_load(args.manifest.read_text())

    overlay_paths = []
    if not args.no_overlay:
        overlay_paths = (
            list(args.overlay)
            if args.overlay
            else [_REPO_ROOT / "experiments" / "baseline_v1_overlay.yaml"]
        )
    applied_overlays: list[dict] = []
    try:
        spec, applied_overlays = apply_overlays(spec, load_overlays(overlay_paths))
    except OverlayViolation as e:
        print(f"{RED}OVERLAY REJECTED{RESET}: {e}", file=sys.stderr)
        return 2

    experiments = spec.get("experiments", [])
    if args.only:
        experiments = [e for e in experiments if e["id"] in set(args.only)]

    print(f"\n{spec.get('manifest')} {spec.get('version')} "
          f"— {len(experiments)} experiment(s)")
    print(f"{DIM}baseline revision declared: {spec.get('baseline_revision')}{RESET}")
    for a in applied_overlays:
        print(f"{DIM}overlay: {a['experiment_id']} -> {a['set_status']} ({Path(a['overlay']).name}){RESET}")
    print()

    # Capture provenance BEFORE running anything: runners set
    # PRAHARI_SCENARIO_YAML as they switch scenarios, so capturing afterwards
    # would record a runner's leftover state instead of the invocation's.
    data_paths = {
        f"{name}.{k}": p for name, cfg in R.PATHS.items() for k, p in cfg.items()
    }
    prov = capture(_REPO_ROOT, data_paths, spec.get("defaults", {}).get("seeds"))

    results: list[ExperimentResult] = []
    for e in experiments:
        r = run_experiment(e, verbose=args.verbose)
        results.append(r)
        head = f"  {r.experiment_id:<24}"
        if r.status in ("BLOCKED", "ERROR"):
            colour = YELLOW if r.status == "BLOCKED" else RED
            print(f"{head}{colour}{r.status}{RESET}  {r.blocked_reason[:96]}")
        else:
            print(f"{head}{DIM}{r.duration_s:5.1f}s{RESET}")
        for c in r.claims:
            if c.status == "BLOCKED":
                continue
            d = f"{c.delta:+.4f}" if c.delta is not None else "   -  "
            ev = "" if c.evidence == "recomputed" else f"  {DIM}[{c.evidence}]{RESET}"
            print(f"      {MARK[c.status]}  {c.claim.key:<44} "
                  f"published {c.claim.published:>9.4f}   observed "
                  f"{c.observed:>9.4f}   delta {d}{ev}")
        print()

    n_match = sum(1 for r in results for c in r.claims if c.status == "MATCH")
    n_drift = sum(1 for r in results for c in r.claims if c.status == "DRIFT")
    n_block = sum(1 for r in results for c in r.claims if c.status == "BLOCKED")

    manifest = {
        "manifest": spec.get("manifest"),
        "version": spec.get("version"),
        "declared_baseline_revision": spec.get("baseline_revision"),
        "overlays_applied": applied_overlays,
        "summary": {
            "claims_matched": n_match,
            "claims_drifted": n_drift,
            "claims_blocked": n_block,
            "experiments_run": len(results),
            "experiments_blocked": sum(
                1 for r in results if r.status in ("BLOCKED", "ERROR")
            ),
        },
        "provenance": prov,
        "experiments": [r.to_dict() for r in results],
    }

    out = args.out or (_REPO_ROOT / "experiments" / "results" /
                       f"{spec.get('manifest')}_{spec.get('version')}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=2, default=str))

    gitp = manifest["provenance"]["git"]
    print("=" * 78)
    print(f"  claims: {GREEN}{n_match} matched{RESET}, "
          f"{RED if n_drift else DIM}{n_drift} drifted{RESET}, "
          f"{YELLOW if n_block else DIM}{n_block} blocked{RESET}")
    print(f"  revision {gitp['revision_short']} on {gitp['branch']}"
          f"{' (DIRTY)' if gitp['dirty'] else ''}")
    print(f"  manifest -> {out}")
    print("=" * 78 + "\n")

    return 1 if n_drift else 0


if __name__ == "__main__":
    raise SystemExit(main())
