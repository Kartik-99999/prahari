#!/usr/bin/env python3
"""SENTINEL Phase 6 — incident-assembly attribution gates.

Every gate is tested by breaking something and proving the gate fires.
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest

from packages.research.assembly.pipelines import (
    EventSetViolation,
    analyst_workload,
    assert_same_event_set,
    fragmentation,
    incident_quality,
    select_events,
)

REPO = Path(__file__).resolve().parents[1]
P6 = REPO / "experiments" / "phase6"


def inc(ids, score=None):
    return {"member_event_ids": list(ids), "incident_score": score or float(len(ids))}


def _p5():
    spec = importlib.util.spec_from_file_location(
        "p5", REPO / "scripts" / "phase5_experiment.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


# ------------------------------------------------------------------ 1 + 2 + 3
def test_assert_same_event_set_passes_and_fails():
    assert_same_event_set(["a", "b"], ["b", "a"], "order must not matter")
    with pytest.raises(EventSetViolation):
        assert_same_event_set(["a", "b"], ["a"], "missing event")
    with pytest.raises(EventSetViolation):
        assert_same_event_set(["a"], ["a", "c"], "injected event")


def test_select_events_is_deterministic_and_threshold_exact():
    ids = [f"e{i}" for i in range(10)]
    s = np.linspace(0.0, 1.0, 10)
    a = select_events(ids, s, 0.5)
    assert a == select_events(ids, s, 0.5)
    assert all(s[ids.index(e)] >= 0.5 for e in a)
    assert len(a) == int((s >= 0.5).sum())


def test_percentile_ranked_scores_give_identical_budgets():
    """Why pipelines A and B are automatically at a fixed alert budget."""
    from packages.research.fusion import operators as OPS

    rng = np.random.default_rng(0)
    ids = [f"e{i}" for i in range(500)]
    for _ in range(3):
        a = OPS.pct(rng.random(500))
        b = OPS.pct(rng.random(500))
        assert len(select_events(ids, a, 0.9)) == len(select_events(ids, b, 0.9))


# ------------------------------------------------------------------ 5 + 6 + 7 + 8
def test_incident_purity_is_correct():
    mal = {"m1", "m2", "m3"}
    q = incident_quality([inc(["m1", "m2", "b1"]), inc(["b2", "b3"])], mal)
    # metrics are rounded to 5dp for readable manifests
    assert q.purity_top == pytest.approx(2 / 3, abs=1e-5)
    assert q.purity_mean == pytest.approx((2 / 3) / 2, abs=1e-5)
    assert q.purity_worst == 0.0
    assert q.purity_weighted == pytest.approx((2 / 3 * 3) / 5, abs=1e-5)
    assert q.coverage == pytest.approx(2 / 3, abs=1e-5)
    assert q.malicious_recovered == 2
    assert q.false_incidents == 1


def test_purity_cannot_be_gamed_by_one_enormous_incident():
    """Unweighted mean purity must punish sweeping everything into one incident."""
    mal = {"m1", "m2"}
    tight = incident_quality([inc(["m1", "m2"])], mal)
    huge = incident_quality([inc(["m1", "m2"] + [f"b{i}" for i in range(98)])], mal)
    assert tight.purity_mean > huge.purity_mean
    assert tight.coverage == huge.coverage == 1.0


def test_fragmentation_is_correct():
    mal = {"m1", "m2", "m3"}
    f = fragmentation([inc(["m1", "b1"]), inc(["m2", "m3"]), inc(["b2"])], mal)
    assert f["over_fragmentation"] == 2
    assert f["clean_incidents"] == 1
    assert f["under_fragmentation_benign_swept"] == 1
    assert f["campaign_in_largest_fragment"] == 2
    assert f["campaign_split_ratio"] == pytest.approx(2 / 3, abs=1e-5)


def test_malicious_coverage_is_correct():
    mal = {"m1", "m2", "m3", "m4"}
    q = incident_quality([inc(["m1", "m2"]), inc(["m3", "b1"])], mal)
    assert q.coverage == pytest.approx(0.75)
    assert q.malicious_recovered == 3


def test_analyst_workload_is_correct_and_rank_sensitive():
    mal = {"m1", "m2"}
    good = [inc(["m1", "m2"]), inc([f"b{i}" for i in range(50)])]
    bad = [inc([f"b{i}" for i in range(50)]), inc(["m1", "m2"])]
    wg, wb = analyst_workload(good, mal), analyst_workload(bad, mal)
    assert wg["1"]["events_reviewed"] == 2 and wg["1"]["incidents_reviewed"] == 1
    assert wb["1"]["events_reviewed"] == 52 and wb["1"]["incidents_reviewed"] == 2


def test_workload_reports_unreached_targets_honestly():
    w = analyst_workload([inc(["m1", "b1"])], {"m1", "m2"})
    assert w["1"]["reached"] is False
    assert w["1"]["events_reviewed"] is None
    assert w["1"]["coverage_achieved"] == pytest.approx(0.5)


def test_incident_metrics_are_deterministic():
    mal = {"m1", "m2"}
    incs = [inc(["m1", "b1"]), inc(["m2", "b2", "b3"])]
    assert incident_quality(incs, mal).to_dict() == incident_quality(incs, mal).to_dict()
    assert fragmentation(incs, mal) == fragmentation(incs, mal)


# ------------------------------------------------------------------ 3 + 4
REAL = pytest.mark.skipif(
    not Path("/Users/kartikbhardwaj/prahari/data/ot/events.jsonl").exists(),
    reason="scenario artifacts absent")


@REAL
def test_fusion_cannot_inject_events_during_assembly_only():
    from packages.research.assembly.pipelines import assemble_from
    from packages.research.fusion import operators as OPS

    ctx = _p5().context("ot", "frozen")
    E = select_events(ctx["event_ids"],
                      OPS.F_ueba_only(ctx["graph"], ctx["anomaly"], ctx["event_ids"]),
                      ctx["inc_mod"].TAU)
    produced = {e for i in assemble_from(ctx, E) for e in i["member_event_ids"]}
    assert produced <= set(E)


@REAL
def test_assembly_is_a_pure_function_of_the_event_set():
    """THE core Phase 6 claim: identical E => identical incidents, whatever the
    fused values were. The second half keeps the test from being vacuous."""
    from packages.research.assembly.pipelines import assemble_from
    from packages.research.fusion import operators as OPS

    ctx = _p5().context("ot", "frozen")
    E = select_events(ctx["event_ids"],
                      OPS.F_ueba_only(ctx["graph"], ctx["anomaly"], ctx["event_ids"]),
                      ctx["inc_mod"].TAU)

    def sig(incs):
        return [(sorted(i["member_event_ids"]), i["incident_score"]) for i in incs]

    assert sig(assemble_from(ctx, E)) == sig(assemble_from(ctx, E))
    assert sig(assemble_from(ctx, E[:-5])) != sig(assemble_from(ctx, E))


@REAL
def test_ranking_only_preserves_event_membership():
    from packages.research.assembly.pipelines import assemble_from
    from packages.research.fusion import operators as OPS

    ctx = _p5().context("ot", "frozen")
    a = OPS.F_ueba_only(ctx["graph"], ctx["anomaly"], ctx["event_ids"])
    f = OPS.OPERATORS["F5b_symmetric_degree"](
        ctx["graph"], ctx["anomaly"], ctx["event_ids"])
    E = select_events(ctx["event_ids"], a, ctx["inc_mod"].TAU)
    base, ranked = assemble_from(ctx, E), assemble_from(ctx, E, rank_score=f)
    assert_same_event_set([e for i in base for e in i["member_event_ids"]],
                          [e for i in ranked for e in i["member_event_ids"]],
                          "ranking-only")
    assert {tuple(sorted(i["member_event_ids"])) for i in base} == \
           {tuple(sorted(i["member_event_ids"])) for i in ranked}


# ------------------------------------------------------------------ 9 + 10
def test_phase6_selects_nothing_and_uses_the_frozen_phase5_operator():
    src = (REPO / "scripts" / "phase6_experiment.py").read_text()
    assert 'FROZEN_OPERATOR = "F5b_symmetric_degree"' in src
    for banned in ("argmax(", "best_operator", "select_operator"):
        assert banned not in src, f"Phase 6 must not select configurations: {banned}"


def test_frozen_assembly_parameters_unchanged():
    from services.graph import fuse
    from services.graph import incidents as inc_mod

    assert inc_mod.TAU == 0.90
    assert inc_mod.CAMPAIGN_WINDOW.days == 30
    assert inc_mod.KEY_KINDS == {"host", "extip"}
    assert inc_mod.MIN_EVENTS == 2
    assert (inc_mod.W_HOSTS, inc_mod.W_EXTDST, inc_mod.W_LATERAL,
            inc_mod.W_SPAN) == (3.0, 4.0, 12.0, 0.2)
    assert inc_mod.ANOM_BASELINE == 0.6
    assert fuse.PR_ALPHA == 0.85


def test_assembly_has_exactly_one_selection_channel():
    """Phase 6's structural claim, re-asserted after Phase 18 changed the score.

    Phase 6 found that fusion reached assembly through exactly ONE line — a
    single comparison of `fused_score` to TAU — which is why fusion had no
    incident-assembly channel and an identical event set produced byte-identical
    incidents. That finding is historical and stands.

    Phase 18 (REL-01) replaced the refuted anomaly-lift score with the validated
    raw-UEBA selection. The *structure* Phase 6 measured is unchanged: assembly
    still has exactly one selection channel, and it is still the only place a
    score can influence membership. Only the score flowing through it changed,
    so this test now asserts the same structural property against the new
    selector, and asserts that fused_score no longer reaches assembly at all.
    """
    src = (REPO / "services" / "graph" / "incidents.py").read_text()
    body = src[src.index("def assemble("):src.index("def _build_incident(")]

    assert "fused_score" not in body, (
        "assemble() still reads fused_score — REL-01 would be reintroduced")

    sel = [ln for ln in body.splitlines()
           if "select_candidates" in ln or "events is not None" in ln]
    assert len(sel) == 1, f"expected ONE selection channel, found {len(sel)}: {sel}"
    assert "select_candidates(df)" in sel[0]


# ------------------------------------------------------------------ 11 + 12
def test_freeze_baseline_still_green():
    r = subprocess.run(
        [sys.executable, "scripts/freeze_baseline.py", "--only",
         "fusion_scenario1", "fusion_scenario2", "ot_detection",
         "--out", "/tmp/p6_freeze.json"],
        cwd=REPO, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_phase1_fingerprints_unchanged():
    from packages.datasets.contract import DatasetStatus
    from packages.datasets.fingerprint import compare_fingerprints, fingerprint_dataset
    from packages.datasets.registry import build_registry, load_lock

    lock = load_lock()
    if not lock:
        pytest.skip("no lock")
    for did, ad in build_registry().items():
        if not ad.available():
            continue
        status, why = compare_fingerprints(
            lock[did], fingerprint_dataset(ad.build()).to_dict())
        assert status == DatasetStatus.AVAILABLE_MATCHED.value, f"{did}: {why}"


def test_prior_phase_artifacts_untouched():
    for p in ("docs/research/PHASE3_TOPOLOGY_ATTRIBUTION.md",
              "docs/research/PHASE4_OT_TOPOLOGY_PRECISION.md",
              "docs/research/PHASE5_CROSS_SCENARIO_FUSION.md",
              "experiments/baseline_v1.yaml"):
        r = subprocess.run(["git", "diff", "--quiet", "HEAD", "--", p],
                           cwd=REPO, capture_output=True)
        assert r.returncode == 0, f"{p} was modified"
