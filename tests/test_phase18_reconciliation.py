#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 18 — REL-01 production-path reconciliation tests.

Phase 17 found that production selected candidate events on `fused_score`
(anomaly-lift, REFUTED by Phases 5-7) while every assembly, security and
evidence result in Phases 8-16 was validated on the raw UEBA percentile. These
tests check that the reconciliation is real rather than declared:

  - production selects raw UEBA, and provably the SAME events as the research
    selector Phases 8-16 measured;
  - `fused_score` cannot influence selection, and there is no silent fallback;
  - `run_fusion` is unreachable from the production entry points;
  - reintroducing fusion FAILS these tests (mutation control), so the verdict is
    a measurement rather than a hardcoded pass.

Deliberately focused. Quality over count.
"""

from __future__ import annotations

import ast
import importlib.util
import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from packages.research.fusion import operators as OPS
from packages.research.release import audit as AUD
from packages.research.release import callgraph as CG
from packages.research.release import config as CFG

from services.graph import incidents as INC

_REPO_ROOT = Path(__file__).resolve().parents[1]
PHASE18 = _REPO_ROOT / "experiments" / "phase18"


def _src(fn_name: str) -> str:
    text = (_REPO_ROOT / "services" / "graph" / "incidents.py").read_text()
    tree = ast.parse(text)
    for n in ast.walk(tree):
        if isinstance(n, ast.FunctionDef) and n.name == fn_name:
            return ast.get_source_segment(text, n)
    raise AssertionError(f"{fn_name} not found in incidents.py")


def _frame(anomaly: list[float], ids: list[str] | None = None) -> pd.DataFrame:
    ids = ids or [f"E{i:04d}" for i in range(len(anomaly))]
    return pd.DataFrame({"event_id": ids, "anomaly_score": anomaly})


# ---------------------------------------------------------------- 1. raw UEBA
def test_production_selector_is_raw_ueba_percentile():
    """select_candidates must be exactly the research operator F_ueba_only."""
    rng = np.random.default_rng(18)
    a = rng.random(500)
    df = _frame(list(a))

    shipped = INC.select_candidates(df)
    validated = {e for e, s in zip(df["event_id"],
                                   OPS.F_ueba_only(None, a, list(df["event_id"])))
                 if s >= INC.TAU}
    assert shipped == validated


def test_selector_honours_tau_without_changing_it():
    """TAU is inclusive: rank/n >= 0.90 keeps the 90th percentile itself.

    On 100 distinct scores that is 11 events, not 10. Stated explicitly because
    an off-by-one here would quietly change the operating point.
    """
    assert INC.TAU == 0.90
    df = _frame(list(np.linspace(0, 1, 100)))
    assert len(INC.select_candidates(df)) == 11


def test_ueba_percentile_matches_the_research_definition():
    a = np.array([0.1, 0.9, 0.5, 0.9, 0.2])
    assert np.allclose(INC.ueba_percentile(a), OPS.pct(a))


# ------------------------------------------- 2. fused_score cannot select
def test_selector_never_reads_fused_score():
    assert "fused_score" not in _src("select_candidates").replace(
        "fall back to fused_score", "")


def test_assembly_never_reads_fused_score():
    assert "fused_score" not in _src("assemble")


def test_fused_score_column_cannot_change_the_selection():
    """The strongest form: hand assembly a hostile fused_score and prove it inert."""
    a = list(np.linspace(0, 1, 50))
    df = _frame(a)
    before = INC.select_candidates(df)

    df["fused_score"] = 1.0            # every event "high" under the old selector
    assert INC.select_candidates(df) == before
    df["fused_score"] = 0.0            # every event "low"
    assert INC.select_candidates(df) == before


def test_selection_is_deterministic_and_order_invariant():
    rng = np.random.default_rng(7)
    a = rng.random(300)
    df = _frame(list(a))
    first = INC.select_candidates(df)
    shuffled = df.sample(frac=1.0, random_state=3).reset_index(drop=True)
    assert INC.select_candidates(shuffled) == first
    assert INC.select_candidates(df) == first


# ----------------------------------------------------- 3. no silent fallback
def test_missing_anomaly_score_fails_loudly():
    df = pd.DataFrame({"event_id": ["E1", "E2"], "fused_score": [1.0, 1.0]})
    with pytest.raises(INC.CandidateSelectionUnavailable):
        INC.select_candidates(df)


def test_non_finite_anomaly_score_fails_loudly():
    for bad in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(INC.CandidateSelectionUnavailable):
            INC.select_candidates(_frame([0.1, 0.2, bad]))


def test_empty_frame_fails_loudly():
    with pytest.raises(INC.CandidateSelectionUnavailable):
        INC.select_candidates(_frame([]))


def test_failure_path_does_not_mention_a_fusion_fallback():
    """A fallback would reinstate a refuted component exactly when unobserved."""
    src = _src("select_candidates")
    assert "raise" in src
    body_after_raise = src[src.index("if \"anomaly_score\" not in df.columns"):]
    assert "df[\"fused_score\"]" not in body_after_raise


# ------------------------------------------------- 4. fusion unreachability
def test_run_fusion_is_unreachable_from_production():
    r = CG.fusion_reachability()
    assert r["fusion_unreachable_from_production"], r["entrypoints"]


@pytest.mark.parametrize("entry", sorted(CG.PRODUCTION_ENTRYPOINTS))
def test_production_entrypoint_reaches_the_validated_selector(entry):
    v = CG.fusion_reachability()["entrypoints"][entry]
    assert v["reaches_selector"] is True
    assert v["fusion_reachable"] is False


def test_callgraph_is_not_vacuous():
    """NEGATIVE CONTROL: it must still find fusion where fusion genuinely runs.

    Without this, a reachability analyser that silently resolved nothing would
    report a clean production graph and be believed.
    """
    g = CG.build_graph()
    for entry in ("services.graph.scenario2_eval:main",
                  "services.graph.ot_eval:main",
                  "packages.evaluation.runners:_fuse_and_assemble"):
        path = CG._path_to(entry, "services.graph.fuse:run_fusion",
                           g["edges"], set())
        assert path, f"analyser failed to find fusion from {entry}"


def test_incident_module_does_not_import_run_fusion():
    tree = ast.parse((_REPO_ROOT / "services" / "graph" / "incidents.py").read_text())
    imported = {a.name for n in ast.walk(tree)
                if isinstance(n, ast.ImportFrom) for a in n.names}
    assert "run_fusion" not in imported


def test_incident_main_does_not_read_the_fused_score_column():
    """Code, not comments — main() explains the removal in a comment."""
    code = "\n".join(ln for ln in _src("main").splitlines()
                     if not ln.strip().startswith("#"))
    assert "fused_score" not in code


# ------------------------------------------------------ 5. mutation control
class _PoisonedServices:
    """Path-like stand-in for services/ so `SERVICES / "graph" / "x.py"` lands on
    the poisoned copy instead of the real module."""

    def __init__(self, target: Path):
        self._t = target

    def __truediv__(self, _other):
        return self

    def read_text(self):
        return self._t.read_text()

    def relative_to(self, _root):
        return Path("services/graph/incidents.py")


def test_reintroducing_fusion_into_the_selector_is_detected(tmp_path):
    """MUTATION: put fused_score back; the audit must refuse the configuration.

    This is what stops REL-01 becoming a hardcoded verdict — the guard has to
    fire on a genuinely corrupted implementation, not on a remembered one.
    """
    original = (_REPO_ROOT / "services" / "graph" / "incidents.py").read_text()
    poisoned = original.replace(
        'return set(df.loc[ueba_percentile(a) >= tau, "event_id"])',
        'return set(df.loc[df["fused_score"] >= tau, "event_id"])')
    assert poisoned != original, "mutation did not apply — the test would be vacuous"

    target = tmp_path / "incidents.py"
    target.write_text(poisoned)

    old = AUD.SERVICES
    try:
        AUD.SERVICES = _PoisonedServices(target)
        sel = AUD.selection_path()
        assert sel["raw_ueba_selector_present"] is False
        assert sel["matches_validated_configuration"] is False
    finally:
        AUD.SERVICES = old


def test_mutation_control_restores_the_real_module():
    """The mutation above must not leak into the rest of the suite."""
    assert AUD.selection_path()["matches_validated_configuration"] is True


def test_corrected_selector_passes_the_same_check():
    """PASSING CONTROL alongside the mutation: the real file must pass."""
    sel = AUD.selection_path()
    assert sel["selects_on_fused_score"] is False
    assert sel["matches_validated_configuration"] is True


# --------------------------------------------------- 6. frozen regression
def _regression() -> dict:
    p = PHASE18 / "regression.json"
    if not p.exists():
        pytest.skip("run: python scripts/phase18_reconcile.py regression")
    return json.loads(p.read_text())


def test_frozen_regression_shipped_equals_validated():
    d = _regression()
    assert d["shipped_equals_validated"] is True


def test_frozen_regression_covers_every_phase8_corpus():
    d = _regression()
    got = {r["scenario"] for r in d["scenarios"]}
    spec = importlib.util.spec_from_file_location(
        "p8", _REPO_ROOT / "scripts" / "phase8_experiment.py")
    P8 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(P8)
    assert got == set(P8.SINGLE) | set(P8.MULTI)


def test_frozen_regression_event_sets_are_identical_everywhere():
    for r in _regression()["scenarios"]:
        assert r["selection_identical"], r["scenario"]
        assert not r["only_in_shipped"] and not r["only_in_validated"]


def test_frozen_regression_incidents_are_byte_identical():
    for r in _regression()["scenarios"]:
        assert r["incidents_sha256_shipped"] == r["incidents_sha256_validated"], \
            r["scenario"]


# ------------------------------------------- 7. configuration consistency
def test_production_config_declares_raw_ueba_selection_on():
    d = CFG.PRODUCTION_DEFAULTS["raw_ueba_selection"]
    assert d["value"] == "ON" and d["status"] is CFG.Status.PRODUCTION


def test_production_config_still_declares_fusion_rejected():
    assert CFG.PRODUCTION_DEFAULTS["fusion"]["status"] is CFG.Status.REJECTED
    assert CFG.PRODUCTION_DEFAULTS["anomaly_lift"]["value"] == "RETIRED"


def test_declared_parameters_still_match_live_code():
    assert CFG.verify_parameters()["match"] is True


def test_no_threshold_moved_in_this_phase():
    """Phase 18 reconciles wiring. It does not retune."""
    live = CFG.live_parameters()
    assert live["TAU"] == 0.90
    assert live["CAMPAIGN_WINDOW_days"] == 30
    assert live["MIN_EVENTS"] == 2
    assert live["OP1_WINDOW_hours"] == 48
    assert live["MAX_ENTITY_EVENTS"] == 1500


def test_config_hash_is_deterministic():
    assert CFG.config_hash() == CFG.config_hash()


# ------------------------------------------------------- 8. assembly intact
def test_assembly_constants_unchanged():
    assert INC.KEY_KINDS == {"host", "extip"}
    assert INC.MIN_EVENTS == 2
    assert INC.CAMPAIGN_WINDOW.days == 30
    assert (INC.W_HOSTS, INC.W_EXTDST, INC.W_LATERAL, INC.W_SPAN) == \
        (3.0, 4.0, 12.0, 0.2)
    assert INC.ANOM_BASELINE == 0.6


def test_assemble_accepts_an_explicit_event_set():
    """The seam evaluators use — it must override, exactly and only."""
    sig = ast.parse(_src("assemble")).body[0]
    kwonly = {a.arg for a in sig.args.kwonlyargs}
    assert "events" in kwonly


# --------------------------------------------- 9. documentation reconciled
@pytest.mark.parametrize("doc", ["README.md", "docs/TECHNICAL_DESIGN.md"])
def test_user_facing_doc_does_not_present_fusion_as_the_production_mechanism(doc):
    t = (_REPO_ROOT / doc).read_text()
    assert "anomaly-lift" not in t.lower() or "rejected" in t.lower() \
        or "not the production" in t.lower(), \
        f"{doc} still presents anomaly-lift as active production behaviour"


@pytest.mark.parametrize("doc", ["README.md", "docs/TECHNICAL_DESIGN.md"])
def test_user_facing_doc_records_the_rejection_without_erasing_history(doc):
    t = (_REPO_ROOT / doc).read_text().lower()
    assert "rejected" in t or "refuted" in t
    # the research history must remain visible, not be deleted
    assert "fusion" in t


# ------------------------------------------------- 10. security regression
def test_security_invariants_still_declared():
    assert len(CFG.SECURITY_INVARIANTS) == 16


def test_no_release_blocking_finding_remains():
    a = AUD.audit()
    assert a["n_blockers"] == 0 and a["release_status"] == "RELEASE_CANDIDATE"


def test_research_components_remain_isolated():
    assert AUD.scan_research_imports()["clean"]
    assert AUD.torch_dependency()["status"] == "RESEARCH_ONLY"


def test_m2_evidence_layer_untouched():
    from packages.research.evidence import layer as EV
    assert EV.MAX_RECORDS == 10_000 and EV.MAX_AGE_DAYS == 90
