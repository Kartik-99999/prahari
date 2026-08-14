#!/usr/bin/env python3
"""Phase 11 gates — independent external validation.

Phase 11's central result is a NEGATIVE one about the CORPUS (no external
dataset can exercise assembly). A negative result of that kind is only credible
if the machinery that produced it is itself tested, so the capability gating and
the calibration math carry unit gates, and the published artifacts carry
artifact gates.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from packages.datasets.contract import FieldRole  # noqa: E402
from packages.research.assembly.stage1 import edges as S1  # noqa: E402
from packages.research.validation import calibration as CAL  # noqa: E402
from packages.research.validation import compatibility as COMPAT  # noqa: E402

OUT = _ROOT / "experiments" / "phase11"
TAU = 0.90


def _artifact(name):
    p = OUT / name
    if not p.exists():
        pytest.skip(f"{name} not generated yet")
    return json.loads(p.read_text())


class FakeSchema:
    def __init__(self, mapping):
        self.mapping = mapping

    def names(self, role):
        return list(self.mapping.get(role, []))


class FakeDataset:
    def __init__(self, mapping):
        self.schema = FakeSchema(mapping)


def ds(**roles):
    m = {}
    for k, v in roles.items():
        m[getattr(FieldRole, k.upper())] = v
    return FakeDataset(m)


# --------------------------------------------------------------------------
# A. CAPABILITY GATING (§D, §J)
# --------------------------------------------------------------------------
def test_full_dataset_supports_everything_except_campaigns():
    a = COMPAT.assess(ds(event_id=["id"], timestamp=["ts"],
                         entity=["actor_user", "host"], label=["y"]))
    caps = {c["capability"]: c["status"] for c in a["capabilities"]}
    assert caps["event_detection"] == COMPAT.SUPPORTED
    assert caps["similarity_graph"] == COMPAT.SUPPORTED
    assert caps["c1_max_span"] == COMPAT.SUPPORTED
    assert caps["e_actor_infra"] == COMPAT.SUPPORTED
    assert caps["campaign_metrics"] == COMPAT.UNAVAILABLE


def test_no_timestamp_blocks_c1_and_the_similarity_graph():
    a = COMPAT.assess(ds(event_id=["id"], entity=["host"], label=["y"]))
    caps = {c["capability"]: c for c in a["capabilities"]}
    assert caps["similarity_graph"]["status"] == COMPAT.UNAVAILABLE
    assert "timestamp" in caps["similarity_graph"]["missing"]
    assert caps["c1_max_span"]["status"] == COMPAT.UNAVAILABLE


def test_no_entity_blocks_the_similarity_graph_even_with_timestamps():
    a = COMPAT.assess(ds(event_id=["id"], timestamp=["ts"], label=["y"]))
    caps = {c["capability"]: c for c in a["capabilities"]}
    assert caps["similarity_graph"]["status"] == COMPAT.UNAVAILABLE
    assert "entity" in caps["similarity_graph"]["missing"]
    assert caps["c1_max_span"]["status"] == COMPAT.UNAVAILABLE, \
        "no component can form, so MAX_SPAN has nothing to bound"


def test_endpoints_count_as_entities_but_not_as_actors():
    a = COMPAT.assess(ds(event_id=["id"], timestamp=["ts"],
                         endpoint_src=["src_ip"], endpoint_dst=["dst_ip"],
                         label=["y"]))
    caps = {c["capability"]: c["status"] for c in a["capabilities"]}
    assert caps["similarity_graph"] == COMPAT.SUPPORTED
    assert caps["e_actor_infra"] == COMPAT.UNAVAILABLE, \
        "an IP is a machine, not a principal"


def test_host_entity_is_not_an_actor():
    assert COMPAT.has_actor({"entity": ["host", "device_id"]}) is False
    assert COMPAT.has_actor({"entity": ["actor_user"]}) is True
    assert COMPAT.has_actor({"entity": ["account_name"]}) is True


def test_missing_label_blocks_detection_and_calibration():
    a = COMPAT.assess(ds(event_id=["id"], timestamp=["ts"], entity=["host"]))
    caps = {c["capability"]: c["status"] for c in a["capabilities"]}
    assert caps["event_detection"] == COMPAT.UNAVAILABLE
    assert caps["calibration_transfer"] == COMPAT.UNAVAILABLE


def test_campaign_metrics_are_always_unavailable_on_label_only_corpora():
    a = COMPAT.assess(ds(event_id=["id"], timestamp=["ts"],
                         entity=["actor_user"], label=["y"]))
    caps = {c["capability"]: c for c in a["capabilities"]}
    assert caps["campaign_metrics"]["status"] == COMPAT.UNAVAILABLE
    assert "campaign_id" in caps["campaign_metrics"]["missing"]


def test_every_capability_carries_a_reason():
    a = COMPAT.assess(ds(event_id=["id"], label=["y"]))
    for c in a["capabilities"]:
        assert c["reason"], c["capability"]


def test_assembly_blockers_are_enumerated():
    a = COMPAT.assess(ds(event_id=["id"], label=["y"]))
    assert a["assembly_validation"] == COMPAT.UNAVAILABLE
    assert set(a["assembly_blockers"]) == {
        "similarity_graph", "c1_max_span", "e_actor_infra", "campaign_metrics"}


def test_failure_classification_maps_schema_gaps_to_f5():
    assert COMPAT.classify_failure("similarity_graph", COMPAT.UNAVAILABLE) == "F5"
    assert COMPAT.classify_failure("e_actor_infra", COMPAT.UNAVAILABLE) == "F5"
    assert COMPAT.classify_failure("calibration_transfer", COMPAT.UNAVAILABLE) == "F6"
    assert COMPAT.classify_failure("event_detection", COMPAT.SUPPORTED) is None


def test_f5_is_documented_as_a_corpus_limitation():
    assert "corpus limitation" in COMPAT.FAILURE_CLASSES["F5"]


# --------------------------------------------------------------------------
# B. CALIBRATION MATH (§O)
# --------------------------------------------------------------------------
def test_budget_selects_the_declared_fraction():
    s = np.arange(1000, dtype=float)
    sel = CAL.budget_selection(s, 0.90)
    assert abs(sel.mean() - 0.10) < 0.002


def test_budget_is_invariant_to_monotone_rescaling():
    s = np.random.default_rng(0).random(500)
    a = CAL.budget_selection(s, 0.90)
    b = CAL.budget_selection(s * 1000 + 7, 0.90)
    assert np.array_equal(a, b)


def test_calibration_reports_actual_fpr_not_just_requested():
    rng = np.random.default_rng(1)
    y = np.zeros(1000, dtype=bool)
    y[:50] = True
    s = rng.random(1000)
    s[y] += 2.0                       # perfectly separable
    d = CAL.calibration_transfer(s, y, 0.90)
    assert d["requested_fpr"] == 0.1
    assert d["actual_fpr"] < d["requested_fpr"], \
        "a good detector spends its budget on true positives"
    assert d["true_positives"] == 50


def test_budget_smaller_than_prevalence_caps_recall():
    """The finding that dominates the CIC results."""
    y = np.zeros(100, dtype=bool)
    y[:60] = True                     # 60% attack
    s = np.linspace(0, 1, 100)
    d = CAL.calibration_transfer(s, y, 0.90)
    assert d["budget_too_small_for_prevalence"] is True
    assert d["recall_ceiling_from_budget"] < 0.25
    assert "capped below 1" in d["interpretation"]


def test_rare_attacks_make_the_budget_mostly_false_positives():
    y = np.zeros(10000, dtype=bool)
    y[:50] = True                     # 0.5% attack
    s = np.random.default_rng(2).random(10000)
    d = CAL.calibration_transfer(s, y, 0.90)
    assert d["budget_too_small_for_prevalence"] is False
    assert "false positives by construction" in d["interpretation"]


def test_calibration_counts_are_self_consistent():
    rng = np.random.default_rng(3)
    y = rng.random(500) < 0.2
    d = CAL.calibration_transfer(rng.random(500), y, 0.90)
    assert d["true_positives"] + d["false_negatives"] == d["n_malicious"]
    assert d["false_positives"] + d["true_negatives"] == d["n_benign"]
    assert d["true_positives"] + d["false_positives"] == d["selected_events"]


def test_ranking_quality_reports_pr_baseline():
    y = np.zeros(1000, dtype=int)
    y[:20] = 1
    r = CAL.ranking_quality(np.random.default_rng(4).random(1000), y)
    assert r["baseline_pr"] == pytest.approx(0.02, abs=1e-9)
    assert 0.0 <= r["roc_auc"] <= 1.0


def test_ranking_quality_handles_single_class():
    r = CAL.ranking_quality(np.random.default_rng(5).random(100), np.zeros(100))
    assert r["roc_auc"] is None
    assert "undefined" in r["note"]


def test_prevalence_sweep_never_duplicates_or_relabels():
    rng = np.random.default_rng(6)
    y = rng.random(4000) < 0.3
    s = rng.random(4000)
    sw = CAL.prevalence_sweep(s, y, 0.90, (0.05, 0.10))
    assert sw["original"]["n_events"] == 4000
    for k in ("0.05", "0.1"):
        if sw[k].get("available"):
            assert sw[k]["n_events"] <= 4000
            assert sw[k]["prevalence"] == pytest.approx(float(k), abs=0.01)


def test_prevalence_sweep_keeps_the_original_result():
    rng = np.random.default_rng(7)
    y = rng.random(2000) < 0.5
    sw = CAL.prevalence_sweep(rng.random(2000), y, 0.90, (0.05,))
    assert "original" in sw
    assert sw["original"]["prevalence"] == pytest.approx(y.mean(), abs=1e-6)


def test_prevalence_sweep_is_deterministic_for_a_seed():
    rng = np.random.default_rng(8)
    y = rng.random(2000) < 0.4
    s = rng.random(2000)
    a = CAL.prevalence_sweep(s, y, 0.90, (0.1,), seed=42)
    b = CAL.prevalence_sweep(s, y, 0.90, (0.1,), seed=42)
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


# --------------------------------------------------------------------------
# C. MASKING (§M, §S)
# --------------------------------------------------------------------------
def test_masking_is_deterministic():
    assert np.array_equal(CAL.mask_events(1000, 0.25, 42),
                          CAL.mask_events(1000, 0.25, 42))
    assert not np.array_equal(CAL.mask_events(1000, 0.25, 42),
                              CAL.mask_events(1000, 0.25, 7))


def test_masking_respects_its_fraction():
    for f in (0.05, 0.10, 0.25, 0.50):
        vis = CAL.mask_events(20000, f, 42)
        assert abs((~vis).mean() - f) < 0.02


def test_masking_is_not_malicious_preferential():
    """Masking malicious events preferentially would manufacture the result."""
    rng = np.random.default_rng(9)
    y = rng.random(20000) < 0.1
    for f in (0.10, 0.25, 0.50):
        rates = []
        for seed in (42, 1, 7, 13, 2024):
            vis = CAL.mask_events(len(y), f, seed)
            rates.append(float((~vis & y).sum()) / int(y.sum()))
        assert abs(float(np.mean(rates)) - f) < 0.02


def test_masking_rejects_invalid_fractions():
    with pytest.raises(ValueError):
        CAL.mask_events(10, 1.0, 42)
    with pytest.raises(ValueError):
        CAL.mask_events(10, -0.1, 42)


def test_masking_curve_reports_spread_not_the_best_seed():
    rng = np.random.default_rng(10)
    y = rng.random(5000) < 0.1
    s = rng.random(5000)
    c = CAL.masking_curve(s, y, 0.90, (0.1, 0.5), (42, 1, 7))
    for k, v in c.items():
        assert {"recall_mean", "recall_sd", "recall_min", "recall_max"} <= set(v)
        assert v["recall_min"] <= v["recall_mean"] <= v["recall_max"]


def test_masking_degrades_recall_monotonically_in_expectation():
    rng = np.random.default_rng(11)
    y = np.zeros(5000, dtype=bool)
    y[:500] = True
    s = rng.random(5000)
    s[y] += 1.5
    c = CAL.masking_curve(s, y, 0.90, (0.05, 0.25, 0.50), (42, 1, 7))
    means = [c[k]["recall_mean"] for k in ("0.05", "0.25", "0.5")]
    assert means == sorted(means, reverse=True)


# --------------------------------------------------------------------------
# D. UNKNOWN / MISSING ACTOR REGRESSION GATE (§K)
# --------------------------------------------------------------------------
@pytest.mark.parametrize("token", [
    None, float("nan"), "", "   ", "unknown", "UNKNOWN", "Unknown",
    "n/a", "N/A", "null", "NULL", "none", "-",
])
def test_no_placeholder_counts_as_a_distinct_actor(token):
    fan = {"SRV": {"alice", "bob"}}
    assert S1.suppressed_reason(frozenset({("host", "SRV")}),
                                S1._actor(token), S1._actor("bob"),
                                fan, S1.ACTOR_INFRA) is None, token


def test_two_real_actors_still_suppress():
    fan = {"SRV": {"alice", "bob"}}
    assert S1.suppressed_reason(frozenset({("host", "SRV")}),
                                S1._actor("alice"), S1._actor("bob"),
                                fan, S1.ACTOR_INFRA) is not None


def test_actor_normalisation_strips_whitespace():
    assert S1._actor("  alice  ") == "alice"


# --------------------------------------------------------------------------
# E. ARTIFACT GATES — the published external run
# --------------------------------------------------------------------------
def test_manifest_freezes_configuration_before_evaluation():
    man = _artifact("phase11_selection_manifest.json")
    cfg = man["frozen_config"]
    assert cfg["TAU_event_selection"] == 0.90
    assert cfg["CAMPAIGN_WINDOW_days"] == 30
    assert cfg["C1_contract"] == "C1_max_span"
    assert cfg["E_ACTOR_INFRA_applied_at"] == ["OP1", "OP3"]
    assert cfg["E_ACTOR_INFRA_default"].startswith("OFF")
    assert man["no_test_time_selection"] is True
    assert len(man["frozen_config_sha256"]) == 64


def test_manifest_config_hash_matches_its_content():
    from packages.datasets.fingerprint import sha256_json

    man = _artifact("phase11_selection_manifest.json")
    assert sha256_json(man["frozen_config"]) == man["frozen_config_sha256"]


def test_ot_scenario_is_not_classified_as_external():
    man = _artifact("phase11_selection_manifest.json")
    assert "ot" in man["independence_tiers"]["IN_DOMAIN"]
    assert "ot" not in man["independence_tiers"]["EXTERNAL_OT"]
    assert man["independence_tiers"]["EXTERNAL_OT"] == ["hai.21_03"]


def test_every_external_dataset_fingerprint_matched():
    c = _artifact("compatibility.json")
    for name, d in c["datasets"].items():
        assert d["fingerprint_match"] is True, f"{name}: {d['dataset_status']}"


def test_external_assembly_validation_is_declared_unavailable_with_evidence():
    c = _artifact("compatibility.json")
    assert c["verdict"]["external_assembly_validation"] == \
        "EXTERNAL_ASSEMBLY_VALIDATION_UNAVAILABLE"
    assert c["verdict"]["datasets_supporting_assembly"] == []
    for name, d in c["datasets"].items():
        assert d["assembly_blockers"], name


def test_independent_ot_topology_validation_is_unavailable():
    c = _artifact("compatibility.json")
    assert c["verdict"]["independent_ot_topology_validation"] == \
        "INDEPENDENT_OT_TOPOLOGY_VALIDATION_UNAVAILABLE"


def test_no_external_dataset_declares_an_actor():
    c = _artifact("compatibility.json")
    for name, d in c["datasets"].items():
        assert not COMPAT.has_actor(d["field_census"]), name


def test_failure_classes_are_dominated_by_schema_incompatibility():
    c = _artifact("compatibility.json")
    fc = c["verdict"]["failure_classes"]
    assert "F5" in fc
    assert len(fc["F5"]) >= 12


def test_detection_ran_or_recorded_a_classified_block():
    d = _artifact("detection.json")
    assert d, "no datasets evaluated"
    for name, r in d.items():
        if r.get("blocked"):
            assert r.get("failure_class") or r.get("status"), name
        else:
            assert r["calibration"]["n_events"] > 0, name


def test_calibration_is_reported_for_every_unblocked_dataset():
    d = _artifact("detection.json")
    for name, r in d.items():
        if r.get("blocked"):
            continue
        cal = r["calibration"]
        for k in ("requested_fpr", "actual_fpr", "precision_at_budget",
                  "recall_at_budget", "prevalence", "recall_ceiling_from_budget"):
            assert k in cal, f"{name}:{k}"


def test_realised_budget_matches_the_requested_budget():
    """The budget itself must transfer even when its FPR does not."""
    d = _artifact("detection.json")
    for name, r in d.items():
        if r.get("blocked"):
            continue
        cal = r["calibration"]
        assert abs(cal["realised_budget_fraction"]
                   - cal["requested_budget_fraction"]) < 0.01, name


def test_in_domain_abc_detection_equality_still_holds():
    reg = _artifact("regression.json")
    for scen, v in reg["in_domain"].items():
        assert v["detection_identical"] is True, scen
        assert len(v["arms"]) == 3, scen


def test_external_abc_comparison_is_recorded_unavailable():
    reg = _artifact("regression.json")
    assert reg["external"]["status"] == "EXTERNAL_ASSEMBLY_VALIDATION_UNAVAILABLE"
    assert reg["external"]["reason"]


# --------------------------------------------------------------------------
# F. BASELINE PROTECTION
# --------------------------------------------------------------------------
def test_baseline_v1_untouched():
    # Scoped to this phase's OWN diff (base -> this phase's branch tip), not to
    # HEAD. Diffing HEAD made the guard blame this phase for a protected-file
    # change made by a LATER phase — Phase 18 deliberately changed
    # services/graph/incidents.py to resolve REL-01, and tripped seven of these
    # at once. Both endpoints are now fixed commits, so this asserts the
    # historical fact it always meant and stays true regardless of what follows.
    r = subprocess.run(["git", "diff", "--exit-code",
                        "sentinel-phase10-assembly-v2-validation",
                        "sentinel-phase11-external-validation", "--",
                        "experiments/baseline_v1.yaml"],
                       cwd=_ROOT, capture_output=True, text=True)
    if "unknown revision" in r.stderr:
        pytest.skip("phase 10 branch unavailable")
    assert r.returncode == 0, r.stdout


def test_services_and_dataset_layer_unmodified():
    # Scoped to this phase's OWN diff (base -> this phase's branch tip), not to
    # HEAD. Diffing HEAD made the guard blame this phase for a protected-file
    # change made by a LATER phase — Phase 18 deliberately changed
    # services/graph/incidents.py to resolve REL-01, and tripped seven of these
    # at once. Both endpoints are now fixed commits, so this asserts the
    # historical fact it always meant and stays true regardless of what follows.
    r = subprocess.run(["git", "diff", "--name-only",
                        "sentinel-phase10-assembly-v2-validation",
                        "sentinel-phase11-external-validation", "--",
                        "services/", "packages/datasets/"],
                       cwd=_ROOT, capture_output=True, text=True)
    if "unknown revision" in r.stderr:
        pytest.skip("phase 10 branch unavailable")
    assert r.stdout.strip() == "", f"modified: {r.stdout}"


def test_no_external_result_altered_the_frozen_config():
    """§R — external data may not select anything."""
    from packages.datasets.fingerprint import sha256_json
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "p11", _ROOT / "scripts" / "phase11_experiment.py")
    p11 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(p11)
    man = _artifact("phase11_selection_manifest.json")
    assert sha256_json(p11.frozen_config()) == man["frozen_config_sha256"], \
        "the live configuration no longer matches the frozen manifest"
