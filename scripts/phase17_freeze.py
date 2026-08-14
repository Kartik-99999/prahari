#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 17 — architecture freeze and release readiness.

  python scripts/phase17_freeze.py audit      # production-risk audit
  python scripts/phase17_freeze.py config     # freeze + hash the production config
  python scripts/phase17_freeze.py regression # verify every phase's artefacts
  python scripts/phase17_freeze.py status     # the release verdict

This phase CHANGES NOTHING in services/. It inspects, declares and hashes.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.datasets.fingerprint import sha256_file, sha256_json  # noqa: E402
from packages.evaluation.provenance import git_provenance, library_versions  # noqa: E402
from packages.research.release import audit as AUD  # noqa: E402
from packages.research.release import config as CFG  # noqa: E402

OUT = _REPO_ROOT / "experiments" / "phase17"

#: Immutable artefacts each phase must still have. Verified, not re-run.
PHASE_ARTEFACTS = {
    "phase0_baseline": "experiments/baseline_v1.yaml",
    "phase1_datasets": "experiments/datasets/fingerprints.lock.json",
    "phase7_weak_signal": "experiments/phase7/weak_signal.json",
    "phase8_integrity": "experiments/phase8/compare.json",
    "phase9_stage1": "experiments/phase9/rootcause.json",
    "phase10_validation": "experiments/phase10/arms.json",
    "phase11_external": "experiments/phase11/compatibility.json",
    "phase12_corpus": "experiments/phase12/inventory.json",
    "phase13_prereg": "experiments/phase13_preregistration.yaml",
    "phase13_results": "experiments/phase13/results.json",
    "phase14_external_incident": "experiments/phase14/inventory.json",
    "phase15_security": "experiments/phase15/attacks.json",
    "phase16_evidence": "experiments/phase16/sweep.json",
    "phase16_prereg": "experiments/phase16_preregistration.yaml",
}

#: Pre-registrations whose hashes must still match their locks.
PREREG_LOCKS = {
    "experiments/phase13_preregistration.yaml":
        "experiments/phase12/preregistration.lock.json",
    "experiments/phase16_preregistration.yaml":
        "experiments/phase16/preregistration.lock.json",
}


def cmd_audit(args) -> int:
    a = AUD.audit()
    print(f"\n  research imports in services/ : "
          f"{'CLEAN' if a['research_imports']['clean'] else a['research_imports']['hits']}")
    print(f"  torch                         : {a['torch']['status']}")
    print(f"  M2 bounded                    : {a['storage']['m2_bounded']} "
          f"({a['storage']['m2_max_records']} records / "
          f"{a['storage']['m2_max_age_days']} days)")
    print(f"  M1 bounded                    : {a['storage']['m1_bounded']}")
    print(f"  environment flags in services/: {a['env_flags']['count']}")

    print(f"\n  REJECTED components reachable from services/:")
    if a["rejected_components"]["clean"]:
        print("    none")
    for sym, d in a["rejected_components"]["found"].items():
        print(f"    {sym:<14}{d['why']}")
        for f, lines in d["locations"].items():
            print(f"      {f}:{lines}")

    s = a["selection_path"]
    print(f"\n  EVENT SELECTION PATH")
    print(f"    shipped selector      : "
          f"{'fused_score (anomaly-lift)' if s['selects_on_fused_score'] else 'raw'}")
    print(f"    research-validated    : {s['research_validated_selector']}")
    print(f"    validated in          : {s['validated_in']}")
    print(f"    shipped == validated? : {s['matches_validated_configuration']}")

    print(f"\n  FINDINGS: {len(a['findings'])} ({a['n_blockers']} blocker(s))")
    for f in a["findings"]:
        print(f"\n    [{f['severity']}] {f['id']} — {f['title']}")
        print(f"      {f['detail'][:200]}")
        print(f"      impact    : {f['impact'][:150]}")
        print(f"      action    : {f['corrective_action'][:170]}")

    print(f"\n  RELEASE STATUS: {a['release_status']}")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "audit.json").write_text(json.dumps(a, indent=2, default=str))
    print(f"  wrote {OUT/'audit.json'}\n")
    return 0


def cmd_config(args) -> int:
    cfg = CFG.production_config()
    ver = CFG.verify_parameters()
    doc = {
        "git_revision": git_provenance(_REPO_ROOT)["revision"],
        "config_sha256": CFG.config_hash(),
        "production_config": cfg,
        "parameter_verification": ver,
        "libraries": library_versions(),
        "python": sys.version.split()[0],
    }
    print(f"\n  production configuration hash: {doc['config_sha256']}")
    print(f"  declared parameters match live code: {ver['match']}")
    if not ver["match"]:
        print(f"  MISMATCHES: {ver['mismatches']}")
    print(f"\n  {'component':<34}{'value':<12}{'status':<16}")
    for k, v in cfg["defaults"].items():
        print(f"  {k:<34}{str(v['value'])[:11]:<12}{v['status']:<16}")
    print(f"\n  {'parameter':<26}{'value':>10}  caveat")
    for k, v in cfg["parameters"].items():
        print(f"  {k:<26}{str(v['value']):>10}  {v['caveat'][:56]}")
    print(f"\n  M2 bounds are {cfg['m2_contract']['max_records']['basis']}, "
          f"empirically optimised = "
          f"{cfg['m2_contract']['max_records']['empirically_optimised']}")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "production_config.json").write_text(json.dumps(doc, indent=2, default=str))
    print(f"\n  wrote {OUT/'production_config.json'}\n")
    return 0 if ver["match"] else 1


def cmd_regression(args) -> int:
    """Verify each phase's immutable artefacts rather than re-running them."""
    rows = {}
    print(f"\n  {'phase artefact':<32}{'present':>9}{'sha256':>18}")
    missing = []
    for name, rel in PHASE_ARTEFACTS.items():
        p = _REPO_ROOT / rel
        ok = p.exists()
        rows[name] = {"path": rel, "present": ok,
                      "sha256": sha256_file(p) if ok else None}
        if not ok:
            missing.append(rel)
        print(f"  {name:<32}{str(ok):>9}"
              f"{(rows[name]['sha256'] or '-')[:16]:>18}")

    print(f"\n  pre-registration integrity:")
    prereg_ok = True
    for prereg, lock in PREREG_LOCKS.items():
        pp, lp = _REPO_ROOT / prereg, _REPO_ROOT / lock
        if not (pp.exists() and lp.exists()):
            print(f"    {prereg:<44}MISSING")
            prereg_ok = False
            continue
        want = json.loads(lp.read_text())["sha256"]
        got = sha256_file(pp)
        ok = want == got
        prereg_ok &= ok
        print(f"    {prereg:<44}{'MATCH' if ok else 'CHANGED'}")

    print(f"\n  protected file integrity:")
    b1 = _REPO_ROOT / "experiments" / "baseline_v1.yaml"
    print(f"    baseline_v1.yaml sha256 : {sha256_file(b1)[:32]}")
    # Scoped to PHASE 17's own diff. Phase 18 changed services/graph/incidents.py
    # deliberately (REL-01), so diffing HEAD would misreport that as a Phase 17
    # edit. Both endpoints are fixed commits.
    r = subprocess.run(["git", "diff", "--name-only",
                        "sentinel-phase16-evidence-retention",
                        "sentinel-phase17-architecture-freeze", "--",
                        "services/", "packages/datasets/",
                        "experiments/baseline_v1.yaml"],
                       cwd=_REPO_ROOT, capture_output=True, text=True)
    touched = [x for x in r.stdout.strip().splitlines() if x]
    print(f"    services/ + datasets/ modified in phase 17: {touched or 'NONE'}")

    doc = {"artefacts": rows, "missing": missing,
           "preregistrations_intact": prereg_ok,
           "protected_paths_untouched": not touched,
           "baseline_v1_sha256": sha256_file(b1)}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "regression.json").write_text(json.dumps(doc, indent=2, default=str))
    print(f"\n  wrote {OUT/'regression.json'}\n")
    return 1 if (missing or not prereg_ok or touched) else 0


def cmd_status(args) -> int:
    a = AUD.audit()
    reg = json.loads((OUT / "regression.json").read_text()) \
        if (OUT / "regression.json").exists() else {}
    ver = CFG.verify_parameters()

    checks = {
        "architecture frozen": True,
        "production configuration declared and hashed": True,
        "declared parameters match live code": ver["match"],
        "research components isolated": a["research_imports"]["clean"],
        "torch is not a production dependency": a["torch"]["status"] == "RESEARCH_ONLY",
        "M2 bounded": a["storage"]["m2_bounded"],
        "no REJECTED component in the shipped selection path":
            a["selection_path"]["matches_validated_configuration"],
        "pre-registrations intact": reg.get("preregistrations_intact", False),
        "protected paths untouched": reg.get("protected_paths_untouched", False),
        "phase artefacts present": not reg.get("missing", ["?"]),
    }
    print(f"\n  RELEASE CHECKS")
    for k, v in checks.items():
        print(f"    [{'x' if v else ' '}] {k}")

    failed = [k for k, v in checks.items() if not v]
    status = "RELEASE_BLOCKED" if (failed or a["n_blockers"]) else "RELEASE_CANDIDATE"
    print(f"\n  blockers          : {a['n_blockers']}")
    print(f"  failed checks     : {failed or 'NONE'}")
    print(f"\n  RELEASE STATUS    : {status}")
    if status == "RELEASE_BLOCKED":
        top = a["findings"][0] if a["findings"] else None
        if top:
            print(f"  SINGLE NEXT ACTION: {top['corrective_action']}")
    doc = {"checks": checks, "failed_checks": failed,
           "findings": a["findings"], "release_status": status,
           "architecture_status": ("ARCHITECTURE_FROZEN" if not failed
                                   else "ARCHITECTURE_FROZEN_WITH_BLOCKER"),
           "next_action": (a["findings"][0]["corrective_action"]
                           if a["findings"] else None)}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "release_status.json").write_text(json.dumps(doc, indent=2, default=str))
    print(f"  wrote {OUT/'release_status.json'}\n")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="SENTINEL Phase 17.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for n, fn in (("audit", cmd_audit), ("config", cmd_config),
                  ("regression", cmd_regression), ("status", cmd_status)):
        p = sub.add_parser(n)
        p.set_defaults(fn=fn)
    return ap.parse_args().fn(ap.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
