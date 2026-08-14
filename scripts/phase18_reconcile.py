#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 18 — REL-01 production-path reconciliation.

  python scripts/phase18_reconcile.py callgraph   # fusion reachability proof
  python scripts/phase18_reconcile.py regression  # SHIPPED PATH == VALIDATED PATH
  python scripts/phase18_reconcile.py status      # the release verdict

The regression is the whole point of the phase. Phases 8-16 validated assembly,
security and evidence retention on the raw-UEBA selection; production used
anomaly-lift. This asks the only question that settles it: does the SHIPPED
selector now produce the SAME event set, and the SAME incidents, as the selector
those phases measured?

It compares. It does not tune, and it selects no new data — every scenario comes
from the frozen corpora the earlier phases already used.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.datasets.fingerprint import sha256_json  # noqa: E402
from packages.evaluation.provenance import git_provenance  # noqa: E402
from packages.research.assembly.pipelines import (  # noqa: E402
    assemble_from,
    select_events,
)
from packages.research.fusion import operators as OPS  # noqa: E402
from packages.research.release import audit as AUD  # noqa: E402
from packages.research.release import callgraph as CG  # noqa: E402

OUT = _REPO_ROOT / "experiments" / "phase18"


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, _REPO_ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _p8():
    return _load("phase8_experiment", "scripts/phase8_experiment.py")


# --------------------------------------------------------------------------
# the regression contract
# --------------------------------------------------------------------------
def _compare_scenario(P8, name: str) -> dict:
    """Shipped selection vs the selection Phases 8-16 validated, on one corpus."""
    ctx = P8.context(name)
    inc = ctx["inc_mod"]
    ids = ctx["event_ids"]

    # What Phases 8-16 measured: F_ueba_only percentile >= TAU.
    validated = set(select_events(
        ids, OPS.F_ueba_only(ctx["graph"], ctx["anomaly"], ids), inc.TAU))

    # What production ships after Phase 18.
    shipped = inc.select_candidates(ctx["df"])

    same = shipped == validated
    inc_v = assemble_from(ctx, sorted(validated))
    inc_s = inc.assemble(ctx["df"], ctx["entities"], ctx["nx"])

    def _norm(incidents):
        return [{"id": i["id"], "n_events": i["n_events"],
                 "score": round(float(i["incident_score"]), 6),
                 "members": sorted(i["member_event_ids"]),
                 "hosts": sorted(i["hosts"]), "span_days": i["span_days"]}
                for i in incidents]

    nv, ns = _norm(inc_v), _norm(inc_s)
    return {
        "scenario": name,
        "n_events": len(ids),
        "n_validated": len(validated),
        "n_shipped": len(shipped),
        "selection_identical": same,
        "only_in_shipped": sorted(shipped - validated)[:20],
        "only_in_validated": sorted(validated - shipped)[:20],
        "n_incidents_validated": len(nv),
        "n_incidents_shipped": len(ns),
        "incidents_identical": nv == ns,
        "incidents_sha256_validated": sha256_json(nv),
        "incidents_sha256_shipped": sha256_json(ns),
    }


def cmd_regression(args) -> int:
    P8 = _p8()
    scenarios = list(P8.SINGLE) + list(P8.MULTI)
    rows = [_compare_scenario(P8, s) for s in scenarios]

    print(f"\n  FROZEN REGRESSION — shipped selector vs the Phase 8-16 selector\n")
    print(f"  {'scenario':<38}{'events':>7}{'sel':>6}{'same':>7}"
          f"{'inc':>5}{'identical':>11}")
    print("  " + "-" * 74)
    for r in rows:
        print(f"  {r['scenario']:<38}{r['n_events']:>7}{r['n_shipped']:>6}"
              f"{str(r['selection_identical']):>7}{r['n_incidents_shipped']:>5}"
              f"{str(r['incidents_identical']):>11}")

    sel_ok = all(r["selection_identical"] for r in rows)
    inc_ok = all(r["incidents_identical"] for r in rows)
    print(f"\n  event-set equality on every corpus  : {sel_ok}")
    print(f"  incident equality on every corpus   : {inc_ok}")
    print(f"\n  SHIPPED PATH == VALIDATED PATH      : {sel_ok and inc_ok}")

    doc = {"scenarios": rows, "selection_identical_everywhere": sel_ok,
           "incidents_identical_everywhere": inc_ok,
           "shipped_equals_validated": sel_ok and inc_ok,
           "git_revision": git_provenance(_REPO_ROOT)["revision"]}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "regression.json").write_text(json.dumps(doc, indent=2, default=str))
    print(f"\n  wrote {OUT/'regression.json'}\n")
    return 0 if (sel_ok and inc_ok) else 1


def cmd_callgraph(args) -> int:
    r = CG.audit_callgraph()
    print("\n  FUSION REACHABILITY FROM PRODUCTION\n")
    for entry, v in r["entrypoints"].items():
        print(f"  {entry}")
        print(f"    {v['description']}")
        print(f"    symbols reachable      : {v['n_reachable']}")
        print(f"    reaches select_candidates : {v['reaches_selector']}")
        print(f"    reaches run_fusion     : {v['fusion_reachable']}")
        for sym, path in v["paths"].items():
            print(f"      PATH {' -> '.join(path)}")
    print(f"\n  fusion unreachable from production: "
          f"{r['fusion_unreachable_from_production']}")

    print("\n  evaluation modules EXCLUDED from the production graph "
          "(they measure fusion by design):")
    for m, why in r["evaluation_modules_excluded"].items():
        print(f"    {m:<38}{why}")

    print("\n  fused_score mentions remaining in services/:")
    for f, v in r["fused_score_mentions"].items():
        print(f"    {f:<44}{v['role']:<14}{v['lines']}")

    print("\n  analysis limits:")
    for lim in r["analysis_limits"]:
        print(f"    - {lim}")

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "callgraph.json").write_text(json.dumps(r, indent=2, default=str))
    print(f"\n  wrote {OUT/'callgraph.json'}\n")
    return 0 if r["fusion_unreachable_from_production"] else 1


def cmd_status(args) -> int:
    a = AUD.audit()
    cg = CG.fusion_reachability()
    reg_p = OUT / "regression.json"
    reg = json.loads(reg_p.read_text()) if reg_p.exists() else {}
    sel = a["selection_path"]

    gates = {
        "production selects raw UEBA": sel["raw_ueba_selector_present"],
        "fused_score cannot influence production selection":
            not sel["selects_on_fused_score"],
        "run_fusion unreachable from production":
            cg["fusion_unreachable_from_production"],
        "no silent fusion fallback": not sel["silent_fusion_fallback"],
        "selector fails closed": sel["selector_fails_closed"],
        "frozen regression passes": reg.get("shipped_equals_validated", False),
        "research components isolated": a["research_imports"]["clean"],
        "M2 bounded": a["storage"]["m2_bounded"],
        "no release-blocking finding": a["n_blockers"] == 0,
    }
    print("\n  PHASE 18 RELEASE GATES")
    for k, v in gates.items():
        print(f"    [{'x' if v else ' '}] {k}")

    failed = [k for k, v in gates.items() if not v]
    status = "RELEASE_BLOCKED" if failed else "RELEASE_CANDIDATE"
    rel01 = "RESOLVED" if not failed else "RELEASE_BLOCKER"
    print(f"\n  failed gates : {failed or 'NONE'}")
    print(f"  REL-01       : {rel01}")
    print(f"  RELEASE STATUS: {status}")

    doc = {"gates": gates, "failed_gates": failed, "rel01": rel01,
           "release_status": status,
           "architecture_status": ("ARCHITECTURE_FROZEN" if not failed
                                   else "ARCHITECTURE_FROZEN_WITH_BLOCKER")}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "release_status.json").write_text(json.dumps(doc, indent=2, default=str))
    print(f"  wrote {OUT/'release_status.json'}\n")
    return 0 if not failed else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="SENTINEL Phase 18.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for n, fn in (("callgraph", cmd_callgraph), ("regression", cmd_regression),
                  ("status", cmd_status)):
        p = sub.add_parser(n)
        p.set_defaults(fn=fn)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
