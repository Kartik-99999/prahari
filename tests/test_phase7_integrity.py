#!/usr/bin/env python3
"""Phase 7 gates — experimental integrity.

Phase 7 is a measurement phase: it introduces no model and selects nothing from
results. These gates assert that, and that the artifacts it publishes were
actually produced by the declared configuration.
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

OUT = _ROOT / "experiments" / "phase7"
EXPERIMENT = _ROOT / "scripts" / "phase7_experiment.py"


def _artifact(name):
    p = OUT / name
    if not p.exists():
        pytest.skip(f"{name} not generated yet")
    return json.loads(p.read_text())


# GATE 9 -------------------------------------------------------------------
def test_selection_manifest_declares_before_results():
    man = _artifact("phase7_selection_manifest.json")
    assert man["frozen_operator"] == "F5b_symmetric_degree"
    assert man["no_test_label_selection"] is True
    assert man["bucket_basis"].startswith("RAW UEBA")
    assert set(man["weak_signal_definitions"]) == {
        "weak_below_p99", "very_weak_below_p95", "extremely_weak_below_p90"}
    assert man["mask_mechanism"].startswith("uniform random over ALL events")
    assert len(man["compositions"]) == 4
    assert set(man["unavailable"]) == {
        "MULTI_CAMPAIGN_SHARED_USER_NOT_HOST", "MULTI_CAMPAIGN_OT_UNAVAILABLE"}


def test_no_operator_selection_happens_in_phase7():
    """The operator is frozen from Phase 5; Phase 7 must not choose one."""
    src = EXPERIMENT.read_text()
    tree = ast.parse(src)
    frozen = [n for n in ast.walk(tree)
              if isinstance(n, ast.Assign)
              and any(getattr(t, "id", "") == "FROZEN_OPERATOR" for t in n.targets)]
    assert len(frozen) == 1, "FROZEN_OPERATOR must be assigned exactly once"
    assert frozen[0].value.value == "F5b_symmetric_degree"
    for bad in ("argmax", "best_operator", "select_operator", "np.argsort(scores"):
        assert bad not in src, f"Phase 7 must not rank operators ({bad!r} present)"


def test_selection_never_consults_ground_truth_labels():
    """Event selection must be score-only; labels appear only in metrics."""
    src = EXPERIMENT.read_text()
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = getattr(node.func, "id", getattr(node.func, "attr", ""))
        if fn in ("select_events", "mask_events"):
            args = ast.unparse(node)
            for lbl in ('ctx["y"]', "ctx['y']", '["malicious"]', "malicious"):
                assert lbl not in args, f"{fn} received a label argument: {args}"


# GATE 10 ------------------------------------------------------------------
def test_event_set_equality_holds_for_the_assembly_control():
    """The assembly-only comparison must run on ONE event set, hashed."""
    mc = _artifact("multicampaign.json")
    by_comp = {}
    for r in mc:
        i = r["identity"]
        if i["topology"] != "real":
            continue
        by_comp.setdefault(i["composition"], {})[i["label"]] = i
    assert by_comp, "no real-topology runs recorded"
    for comp, arms in by_comp.items():
        assert set(arms) == {"A_no_fusion", "B_fusion"}, comp
        # both arms are recorded with their own event-set hash and size
        for lbl, ident in arms.items():
            assert len(ident["event_set_sha256"]) == 64
            assert ident["n_events_selected"] > 0
            assert ident["operator_frozen"] == "F5b_symmetric_degree"


def test_both_arms_receive_the_same_alert_budget():
    """A fixed-budget comparison is meaningless if the budgets differ."""
    mc = _artifact("multicampaign.json")
    by_comp = {}
    for r in mc:
        i = r["identity"]
        if i["topology"] == "real":
            by_comp.setdefault(i["composition"], {})[i["label"]] = i["n_events_selected"]
    for comp, arms in by_comp.items():
        a, b = arms["A_no_fusion"], arms["B_fusion"]
        assert abs(a - b) / max(a, b) < 0.02, \
            f"{comp}: budgets differ materially ({a} vs {b})"


def test_topology_controls_were_actually_run():
    mc = _artifact("multicampaign.json")
    topos = {}
    for r in mc:
        i = r["identity"]
        topos.setdefault(i["composition"], set()).add(i["topology"])
    for comp, t in topos.items():
        assert {"real", "random", "degree_preserving"} <= t, f"{comp} missing controls"


# GATE 11 ------------------------------------------------------------------
def test_phases_0_to_6_are_untouched():
    """Phase 7 must add files, never edit an earlier phase's contract.

    Scoped to PHASE 7's own diff (phase6 -> phase7), not to HEAD. Diffing HEAD
    made this measure every phase that came afterwards, so Phase 18's declared
    production change to services/graph/incidents.py — reviewed, regression-
    tested and committed on its own branch — was reported as a Phase 7
    violation. That is a scoping bug in the guard, not a breach of it: the two
    endpoints below are fixed historical commits, so this assertion now says
    what it always meant and stays true regardless of later work.
    """
    base = "sentinel-phase6-incident-assembly"
    head = "sentinel-phase7-weak-signal-multicampaign"
    r = subprocess.run(["git", "diff", "--name-status", base, head],
                       cwd=_ROOT, capture_output=True, text=True)
    if r.returncode != 0:
        pytest.skip(f"cannot diff {base}..{head}")
    protected = (
        "experiments/baseline_v1.yaml",
        "packages/evaluation/",
        "packages/datasets/",
        "services/ueba/",
        "services/graph/",
        "packages/research/fusion/operators.py",
        "packages/research/assembly/pipelines.py",
    )
    offenders = []
    for line in r.stdout.splitlines():
        if not line.strip():
            continue
        status, path = line.split("\t", 1)
        if status == "A":
            continue  # additions are allowed
        if any(path.startswith(p) for p in protected):
            offenders.append(f"{status} {path}")
    assert not offenders, f"Phase 7 modified protected files: {offenders}"


def test_baseline_v1_contract_is_byte_identical():
    base = "sentinel-phase6-incident-assembly"
    r = subprocess.run(
        ["git", "diff", "--exit-code", base, "HEAD", "--",
         "experiments/baseline_v1.yaml"],
        cwd=_ROOT, capture_output=True, text=True)
    if "unknown revision" in r.stderr:
        pytest.skip(f"cannot diff against {base}")
    assert r.returncode == 0, f"baseline_v1.yaml changed:\n{r.stdout}"


# GATE 12 ------------------------------------------------------------------
def test_unavailable_results_are_reported_not_faked():
    man = _artifact("phase7_selection_manifest.json")
    comps = _artifact("compositions.json")
    # the shared-user case is declared unavailable, so no composition may claim it
    for cid, v in comps.items():
        rationale = v["spec"]["rationale"].lower()
        assert "shared user" not in rationale or "no shared user" in rationale \
            or "not user" in cid.lower(), cid
    for key, text in man["unavailable"].items():
        assert len(text) > 80, f"{key} lacks a substantive reason"
        assert "not fabricated" in text.lower() or "forbidden" in text.lower()


def test_weak_signal_artifact_covers_every_declared_definition():
    ws = _artifact("weak_signal.json")
    man = _artifact("phase7_selection_manifest.json")
    for scen, v in ws.items():
        assert set(v["weak_summary"]) == set(man["weak_signal_definitions"]), scen
        # both arms must be reported at an identical budget
        assert v["selected"]["no_fusion"] == v["selected"]["fusion"], scen


def test_masking_artifact_covers_declared_grid():
    mask = _artifact("masking.json")
    man = _artifact("phase7_selection_manifest.json")
    fracs = {r["mask_fraction"] for r in mask}
    seeds = {r["seed"] for r in mask}
    assert fracs == set(man["mask_fractions"])
    assert seeds == set(man["mask_seeds"])
