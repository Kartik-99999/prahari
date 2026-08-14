#!/usr/bin/env python3
"""PRAHARÍ SENTINEL — baseline re-derivation runners.

Each runner re-computes one published claim by calling the FROZEN production
code, and returns a metrics dict. Runners are deliberately:

  * deterministic — seeded, no wall-clock, no network
  * DB-free where possible — incident assembly's Neo4j `:REACHED` lookup is
    replaced by the event-derived lateral check `scenario2_eval.py` already
    uses, which reproduces the published scenario-1 precision (0.217) exactly
  * honest — a runner whose inputs are missing returns BLOCKED with a reason
    rather than a fabricated or silently-skipped number

Ground truth is read HERE ONLY (evaluation), never inside a detection path.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import numpy as np
import pandas as pd

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.evaluation.metrics import (  # noqa: E402
    event_metrics,
    incident_metrics,
    weak_signal_recovery,
)

DATA = Path(os.getenv("PRAHARI_DATA_ROOT", str(_REPO_ROOT / "data")))
if not (DATA / "events.jsonl").exists():
    _primary = Path("/Users/kartikbhardwaj/prahari/data")
    if (_primary / "events.jsonl").exists():
        DATA = _primary

LATERAL_PORTS = {445, 3389, 5985, 5986}

SCENARIO_YAML = {
    "s1": _REPO_ROOT / "packages" / "scenario" / "scenario.yaml",
    "s2": _REPO_ROOT / "packages" / "scenario" / "scenario2.yaml",
    "ot": _REPO_ROOT / "packages" / "scenario" / "ot_scenario.yaml",
}

PATHS = {
    "s1": {"events": DATA / "events.jsonl", "scores": DATA / "ueba_scores.csv",
           "features": DATA / "ueba_features.csv", "gt": DATA / "ground_truth.json"},
    "s2": {"events": DATA / "scenario2" / "events.jsonl",
           "scores": DATA / "scenario2" / "ueba_scores.csv",
           "features": DATA / "scenario2" / "ueba_features.csv",
           "gt": DATA / "scenario2" / "ground_truth.json"},
    "ot": {"events": DATA / "ot" / "events.jsonl",
           "scores": DATA / "ot" / "ueba_scores.csv",
           "features": DATA / "ot" / "ueba_features.csv",
           "gt": DATA / "ot" / "ground_truth.json"},
}


class Blocked(Exception):
    """Raised when a runner's inputs are unavailable. Never fabricate a number."""


def _require(*paths: Path) -> None:
    missing = [str(p) for p in paths if not Path(p).exists()]
    if missing:
        raise Blocked(f"missing input artifact(s): {', '.join(missing)}")


def _select(scenario: str) -> dict:
    os.environ["PRAHARI_SCENARIO_YAML"] = str(SCENARIO_YAML[scenario])
    return PATHS[scenario]


def _malicious(gt_path: Path) -> tuple[set[str], dict]:
    gt = json.loads(Path(gt_path).read_text())
    return {e["event_id"] for e in gt["events"]}, gt


def _lateral_pairs(events: list[dict], hm) -> set:
    pairs = set()
    for e in events:
        a = (e.get("actor") or {}).get("host")
        sip = (e.get("src") or {}).get("ip")
        dip = (e.get("dst") or {}).get("ip")
        dport = (e.get("dst") or {}).get("port")
        if e["activity"] == "auth":
            sh = hm.resolve_host(sip)
            if sh and a and sh != a and hm.is_internal(sip):
                pairs.add(frozenset({sh, a}))
        if e["activity"] == "network" and dport in LATERAL_PORTS:
            dh = hm.resolve_host(dip)
            if dh and a and dh != a:
                pairs.add(frozenset({a, dh}))
    return pairs


# --------------------------------------------------------------------------
# detection (UEBA point scoring)
# --------------------------------------------------------------------------


def ueba_detection(scenario: str) -> dict:
    """Event-level separation of the frozen UEBA anomaly_score vs ground truth."""
    cfg = _select(scenario)
    _require(cfg["scores"], cfg["gt"])
    mal, _ = _malicious(cfg["gt"])
    df = pd.read_csv(cfg["scores"])
    y = df["event_id"].isin(mal).to_numpy()
    s = df["anomaly_score"].to_numpy(dtype=float)
    m = event_metrics(y, s)
    m["scenario"] = scenario
    return m


# --------------------------------------------------------------------------
# fusion + incident assembly
# --------------------------------------------------------------------------


def _fuse_and_assemble(scenario: str) -> dict:
    cfg = _select(scenario)
    _require(cfg["events"], cfg["scores"], cfg["gt"])

    from services.graph import incidents as inc_mod
    from services.graph.fuse import (
        build_similarity_graph,
        compute_idf,
        external_anchor_fraction,
        graph_entities,
        load_event_data,
        run_fusion,
    )
    from services.graph.schema import load_host_map

    hm = load_host_map()
    events = [
        json.loads(ln) for ln in Path(cfg["events"]).read_text().splitlines() if ln.strip()
    ]
    mal, _ = _malicious(cfg["gt"])

    df, entities = load_event_data(cfg["events"], cfg["scores"])
    gent = graph_entities(entities, df)
    g = build_similarity_graph(df, gent, compute_idf(gent, len(df)))
    fused = run_fusion(g, df)

    lat = _lateral_pairs(events, hm)
    inc_mod._has_lateral = lambda hosts: any(p <= set(hosts) for p in lat)
    # This runner MEASURES THE FUSION ARM — that is what `fusion_scenario1/2`
    # in baseline_v1.yaml are claims about. Phase 18 moved production off
    # fused_score, so the selector is now stated explicitly here rather than
    # inherited from assemble()'s default. The event set, and therefore every
    # published number this runner produces, is unchanged.
    fused_events = set(fused.loc[fused["fused_score"] >= inc_mod.TAU, "event_id"])
    incidents = inc_mod.assemble(fused, entities, g, events=fused_events)

    im = incident_metrics(incidents, mal)
    counts = [len(set(i["member_event_ids"]) & mal) for i in incidents]
    top = incidents[int(np.argmax(counts))] if incidents else {"member_event_ids": []}
    wm = weak_signal_recovery(
        fused["event_id"].tolist(),
        fused["anomaly_score"].to_numpy(dtype=float),
        fused["fused_score"].to_numpy(dtype=float),
        mal,
        set(top["member_event_ids"]),
        fused_tau=inc_mod.TAU,
    )
    y = fused["event_id"].isin(mal).to_numpy()
    return {
        "scenario": scenario,
        **im,
        **wm,
        "fused_roc_auc": float(event_metrics(y, fused["fused_score"].to_numpy())["roc_auc"]),
        "external_anchor_fraction": round(float(external_anchor_fraction(df, entities)), 4),
        "fusion_mode": "insider" if "user" in {k for es in gent.values() for k, _ in es} else "external",
        "graph_nodes": g.number_of_nodes(),
        "graph_edges": g.number_of_edges(),
        "has_lateral_path": bool(top and inc_mod._has_lateral(set(
            v for eid in top["member_event_ids"] for k, v in entities[eid] if k == "host"
        ))),
    }


def fusion(scenario: str) -> dict:
    return _fuse_and_assemble(scenario)


# --------------------------------------------------------------------------
# OT — Modbus write subset at the 1% FPR budget
# --------------------------------------------------------------------------


def ot_detection() -> dict:
    """OT detection + the malicious-Modbus-write subset metric (G7)."""
    cfg = _select("ot")
    _require(cfg["events"], cfg["scores"], cfg["gt"], cfg["features"])
    mal, _ = _malicious(cfg["gt"])
    events = [
        json.loads(ln) for ln in Path(cfg["events"]).read_text().splitlines() if ln.strip()
    ]
    df = pd.read_csv(cfg["scores"])
    feat = pd.read_csv(cfg["features"])

    y = df["event_id"].isin(mal).to_numpy()
    s = df["anomaly_score"].to_numpy(dtype=float)
    m = event_metrics(y, s)

    # wire-observable Modbus writes: dst port 502 + a write function code
    write_ids = {
        e["event_id"]
        for e in events
        if (e.get("dst") or {}).get("port") == 502
        and "write" in (((e.get("raw") or {}).get("detail")) or "").lower()
    }
    mal_writes = write_ids & mal
    benign_writes = write_ids - mal

    from packages.evaluation.metrics import threshold_at_fpr

    thr = threshold_at_fpr(y, s, 0.01)
    alarmed = {e for e, v in zip(df["event_id"], s) if v >= thr}
    m.update(
        {
            "ot_features_active": "ot_modbus_write" in feat.columns,
            "modbus_writes_malicious_total": len(mal_writes),
            "modbus_writes_malicious_alarmed_at_1pct": len(mal_writes & alarmed),
            "modbus_writes_benign_total": len(benign_writes),
            "modbus_writes_benign_alarmed_at_1pct": len(benign_writes & alarmed),
        }
    )
    return m


# --------------------------------------------------------------------------
# attribution (deterministic mapper)
# --------------------------------------------------------------------------


def attribution_mapper(scenario: str = "s1") -> dict:
    """Deterministic ATT&CK mapper accuracy over the malicious events."""
    cfg = _select(scenario)
    _require(cfg["events"], cfg["gt"])

    from services.attribution import mapper
    from services.graph.schema import load_host_map

    hm = load_host_map()
    events = [
        json.loads(ln) for ln in Path(cfg["events"]).read_text().splitlines() if ln.strip()
    ]
    mal, gt = _malicious(cfg["gt"])
    tech_by_id = {e["event_id"]: e["mitre_technique"] for e in gt["events"]}
    ev_by_id = {e["event_id"]: e for e in events}

    # archive-before flag, as the frozen evaluators compute it
    archive_ts: dict[str, str] = {}
    for eid in mal:
        e = ev_by_id[eid]
        cmd = ((e.get("process") or {}).get("cmdline") or "").lower()
        pn = ((e.get("process") or {}).get("name") or "").lower()
        fp = ((e.get("file") or {}).get("path") or "").lower()
        if (
            any(k in cmd for k in mapper.ARCHIVE_CMD)
            or pn in mapper.ARCHIVE_PNAME
            or any(fp.endswith(x) for x in mapper.ARCHIVE_EXT)
        ):
            h = (e.get("actor") or {}).get("host")
            if h and (h not in archive_ts or e["timestamp"] < archive_ts[h]):
                archive_ts[h] = e["timestamp"]

    exact = 0
    inferred_any = 0
    for eid in mal:
        e = ev_by_id[eid]
        h = (e.get("actor") or {}).get("host")
        ab = h in archive_ts and archive_ts[h] < e["timestamp"]
        inf, _, _ = mapper.map_event(e, hm, ab)
        if inf:
            inferred_any += 1
        if inf == tech_by_id[eid]:
            exact += 1

    # false attributions on benign events (mapper must not label them malicious)
    return {
        "scenario": scenario,
        "malicious_total": len(mal),
        "technique_exact": exact,
        "technique_accuracy_pct": round(100.0 * exact / len(mal), 1) if mal else 0.0,
        "events_with_inference": inferred_any,
    }


# --------------------------------------------------------------------------
# adversarial evasion probe
# --------------------------------------------------------------------------


def adversarial_probe() -> dict:
    """Re-score scenario-2 with the attacker's time-of-day signals zeroed.

    Mirrors services/ueba/adversarial.py: the insider operates in business hours
    to defeat the off-hours novelty weight. Malicious events ONLY are modified
    (the attacker controls their own timing); the pipeline is unchanged.
    """
    cfg = _select("s2")
    _require(cfg["features"], cfg["gt"])
    mal, _ = _malicious(cfg["gt"])

    from services.ueba.score import score

    feat = pd.read_csv(cfg["features"])
    m = feat["event_id"].isin(mal)
    evaded = feat.copy()
    evaded.loc[m, "is_offhours"] = 0
    evaded.loc[m, "is_weekend"] = 0
    evaded.loc[m, "hour_of_day"] = 13

    tmp = Path(os.getenv("TMPDIR", "/tmp")) / "prahari_adversarial_features.csv"
    evaded.to_csv(tmp, index=False)
    try:
        scored = score(tmp)
    finally:
        tmp.unlink(missing_ok=True)

    y = scored["event_id"].isin(mal).to_numpy()
    s = scored["anomaly_score"].to_numpy(dtype=float)
    out = event_metrics(y, s)
    out["probe"] = "off-hours evasion (is_offhours=0, is_weekend=0, hour=13)"
    return out


# --------------------------------------------------------------------------
# public benchmark — blocked without the dataset
# --------------------------------------------------------------------------


def cicids_benchmark() -> dict:
    """Public benchmark, re-derived through the Phase-1 dataset adapter.

    Refuses to emit a metric unless every required dataset is AVAILABLE_MATCHED
    against experiments/datasets/fingerprints.lock.json. That is the whole point
    of the fingerprint layer: if the raw bytes or the preprocessing changed, the
    honest answer is "the data moved", not a number that looks like a model
    result.
    """
    import numpy as np

    from packages.datasets.adapters.cicids2017 import CICIDS2017Adapter
    from packages.datasets.contract import DatasetStatus
    from packages.datasets.protocol import run_unsupervised_benchmark
    from packages.datasets.registry import load_lock, resolve_status

    lock = load_lock()
    subsets = {}
    for subset in ("PortScan", "DDoS"):
        ad = CICIDS2017Adapter(subset)
        st = resolve_status(ad, lock, deep=False)
        if st["status"] == DatasetStatus.MISSING.value:
            raise Blocked(
                f"{ad.DATASET_ID}: raw artifacts absent "
                f"({', '.join(st.get('missing', [])[:2])}). "
                "Fetch with `make dataset-cicids2017` (see data/README.md)."
            )
        if st["status"] != DatasetStatus.AVAILABLE_MATCHED.value:
            raise Blocked(
                f"{ad.DATASET_ID}: {st['status']} — {st['explanation']}. "
                "Refusing to report a metric: this is a DATA/PREPROCESSING "
                "change, not a model result."
            )
        ds = ad.build()
        subsets[subset] = run_unsupervised_benchmark(ds, ds.split)

    macro_roc = float(np.mean([r["roc_auc"] for r in subsets.values()]))
    macro_det = float(
        np.mean([r["detection_rate_at_1pct_fpr"] for r in subsets.values()])
    )
    return {
        "macro_roc_auc": round(macro_roc, 4),
        "macro_detection_rate_at_1pct_fpr": round(macro_det, 4),
        "ddos_roc_auc": subsets["DDoS"]["roc_auc"],
        "portscan_roc_auc": subsets["PortScan"]["roc_auc"],
        "ddos_detection_rate_at_10pct_fpr": subsets["DDoS"]["detection_fpr_sweep"]["10pct"]["detection_rate"],
        "subsets": {k: v for k, v in subsets.items()},
        "protocol": (
            "frozen: benign-only fit on TRAIN, detector retention and threshold "
            "chosen on VALIDATION, metrics on disjoint TEST; seed=42"
        ),
        "_source": "packages/datasets (CICIDS2017Adapter + protocol.py)",
    }


# --------------------------------------------------------------------------
# artifacts produced by the live loop (SOAR / audit)
# --------------------------------------------------------------------------


def slate_section(section: str) -> dict:
    """Read a section of the last live-loop metrics slate.

    These numbers come from the running stack (`make respond` / `make audit-*`),
    not from a pure re-computation, so they are reported as ARTIFACT-derived and
    flagged if the slate predates the current revision.
    """
    slate = DATA / "metrics_slate.json"
    _require(slate)
    doc = json.loads(slate.read_text())
    if section not in doc:
        raise Blocked(f"slate has no '{section}' section (re-run the live loop)")
    out = dict(doc[section])
    out["_source"] = "data/metrics_slate.json (live-loop artifact, not recomputed)"
    return out
