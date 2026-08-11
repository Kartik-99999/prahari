#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 7 — direct weak-signal recovery measurement.

Fusion's ORIGINAL stated purpose was to recover weak signals: malicious events
the point detector scores too low to alert on, lifted by the behaviour of their
neighbours. Phases 5 and 6 measured only the NET effect at a fixed budget. This
module measures the claim directly.

THE CIRCULARITY TRAP, AND HOW IT IS AVOIDED
-------------------------------------------
"Weak signal" must NOT mean "an event fusion happens to detect" — that would make
the hypothesis unfalsifiable. Every bucket here is defined purely on the RAW UEBA
anomaly percentile, computed before any fusion operator is applied, and the
bucket edges are declared as module constants rather than chosen after seeing a
result. A test asserts bucket assignment is a function of the raw score alone.

Detection is membership of the selected event set (raw score or fused score at
TAU), so "recovered" means: this malicious event is in the fused selection and
not in the no-fusion selection. Because both selections are the same SIZE
(percentile-ranked scores at a fixed TAU), every recovery is paid for by
displacing something else — which is exactly the trade the marginal-cost table
reports.
"""

from __future__ import annotations

import numpy as np

#: Declared BEFORE any fusion result was inspected. Edges are raw-UEBA
#: percentile ranges, ordered strongest-first.
BUCKETS: tuple[tuple[str, float, float], ...] = (
    ("top_1pct", 0.99, 1.01),
    ("1_5pct", 0.95, 0.99),
    ("5_10pct", 0.90, 0.95),
    ("10_25pct", 0.75, 0.90),
    ("25_50pct", 0.50, 0.75),
    ("50_75pct", 0.25, 0.50),
    ("75_90pct", 0.10, 0.25),
    ("90_99pct", 0.01, 0.10),
    ("bottom_1pct", -0.01, 0.01),
)

#: Three weak-signal definitions, all declared up front; results are reported
#: against all three so no definition can be picked after the fact.
WEAK_DEFINITIONS = {
    "weak_below_p99": 0.99,
    "very_weak_below_p95": 0.95,
    "extremely_weak_below_p90": 0.90,
}


def raw_percentile(anomaly: np.ndarray) -> np.ndarray:
    """Percentile rank of the RAW UEBA score. The only basis for bucketing."""
    from scipy.stats import rankdata

    return rankdata(anomaly, method="average") / len(anomaly)


def assign_buckets(raw_pct: np.ndarray) -> np.ndarray:
    out = np.empty(len(raw_pct), dtype=object)
    for name, lo, hi in BUCKETS:
        out[(raw_pct > lo) & (raw_pct <= hi)] = name
    out[out == None] = BUCKETS[-1][0]  # noqa: E711 — exact 0.0 falls through
    return out


def recovery_by_bucket(event_ids: list[str], y: np.ndarray, anomaly: np.ndarray,
                       sel_nofusion: set[str], sel_fusion: set[str]) -> list[dict]:
    """TABLE 1 — incremental weak-signal recovery, by RAW anomaly percentile."""
    rp = raw_percentile(anomaly)
    buckets = assign_buckets(rp)
    rows = []
    for name, _lo, _hi in BUCKETS:
        m = (buckets == name)
        mal = m & y
        if not m.any():
            continue
        ids = np.array(event_ids)
        det_a = np.array([e in sel_nofusion for e in ids])
        det_b = np.array([e in sel_fusion for e in ids])
        rows.append({
            "bucket": name,
            "events": int(m.sum()),
            "malicious": int(mal.sum()),
            "detected_no_fusion": int((mal & det_a).sum()),
            "detected_fusion": int((mal & det_b).sum()),
            "recovered_by_fusion": int((mal & det_b & ~det_a).sum()),
            "lost_by_fusion": int((mal & det_a & ~det_b).sum()),
            "benign_added_by_fusion": int((m & ~y & det_b & ~det_a).sum()),
            "benign_removed_by_fusion": int((m & ~y & det_a & ~det_b).sum()),
        })
    return rows


def weak_signal_summary(event_ids: list[str], y: np.ndarray, anomaly: np.ndarray,
                        sel_nofusion: set[str], sel_fusion: set[str]) -> dict:
    """Recovery under each declared weak-signal definition (sensitivity, §E)."""
    rp = raw_percentile(anomaly)
    ids = np.array(event_ids)
    det_a = np.array([e in sel_nofusion for e in ids])
    det_b = np.array([e in sel_fusion for e in ids])
    out = {}
    for name, cut in WEAK_DEFINITIONS.items():
        w = rp < cut
        mal_w = w & y
        out[name] = {
            "threshold_raw_percentile": cut,
            "malicious_weak": int(mal_w.sum()),
            "detected_no_fusion": int((mal_w & det_a).sum()),
            "detected_fusion": int((mal_w & det_b).sum()),
            "net_recovered": int((mal_w & det_b).sum() - (mal_w & det_a).sum()),
            "recovered": int((mal_w & det_b & ~det_a).sum()),
            "lost": int((mal_w & det_a & ~det_b).sum()),
        }
    return out


def gain_loss_events(event_ids: list[str], y: np.ndarray, anomaly: np.ndarray,
                     fused: np.ndarray, sel_nofusion: set[str], sel_fusion: set[str],
                     graph, malicious: set[str]) -> dict:
    """TABLE 2 — the per-event FUSION GAIN / FUSION LOSS dataset.

    Post-hoc explanation ONLY. Nothing here is fed back into any model, and a
    test asserts the function is read-only with respect to its inputs.
    """
    from collections import defaultdict

    idx = {e: i for i, e in enumerate(event_ids)}
    nbr = defaultdict(list)
    reltypes = defaultdict(set)
    for e in graph.edges:
        a, b = idx.get(e.source), idx.get(e.destination)
        if a is None or b is None or a == b:
            continue
        nbr[a].append(b)
        nbr[b].append(a)
        reltypes[a].add(e.edge_type)
        reltypes[b].add(e.edge_type)

    rp = raw_percentile(anomaly)
    fp = raw_percentile(fused)

    def describe(i: int) -> dict:
        ns = nbr.get(i, [])
        nb_anom = [float(anomaly[j]) for j in ns]
        return {
            "event_id": event_ids[i],
            "ground_truth": "malicious" if y[i] else "benign",
            "raw_anomaly_score": round(float(anomaly[i]), 6),
            "raw_percentile": round(float(rp[i]), 6),
            "fused_score": round(float(fused[i]), 6),
            "fused_percentile": round(float(fp[i]), 6),
            "degree": len(ns),
            "neighbour_count": len(ns),
            "neighbour_anomaly_mean": round(float(np.mean(nb_anom)), 6) if ns else None,
            "neighbour_anomaly_max": round(float(np.max(nb_anom)), 6) if ns else None,
            "malicious_neighbours": int(sum(1 for j in ns if event_ids[j] in malicious)),
            "benign_neighbours": int(sum(1 for j in ns if event_ids[j] not in malicious)),
            "relation_types": sorted(reltypes.get(i, ())),
        }

    gains, losses = [], []
    for i, e in enumerate(event_ids):
        in_a, in_b = e in sel_nofusion, e in sel_fusion
        if in_b and not in_a:
            gains.append(describe(i))
        elif in_a and not in_b:
            losses.append(describe(i))

    def split(rows):
        return ([r for r in rows if r["ground_truth"] == "malicious"],
                [r for r in rows if r["ground_truth"] == "benign"])

    gm, gb = split(gains)
    lm, lb = split(losses)
    return {
        "n_gained": len(gains), "n_lost": len(losses),
        "malicious_gained": len(gm), "benign_gained": len(gb),
        "malicious_lost": len(lm), "benign_lost": len(lb),
        "net_malicious": len(gm) - len(lm),
        "net_benign": len(gb) - len(lb),
        "malicious_gained_events": gm[:40],
        "malicious_lost_events": lm[:40],
        "benign_gained_sample": gb[:10],
    }


def matched_coverage(event_ids: list[str], y: np.ndarray, score: np.ndarray,
                     targets: tuple[float, ...] = (0.5, 0.7, 0.8, 0.9)) -> dict:
    """TABLE 4 — cost of reaching a fixed MALICIOUS COVERAGE by score order.

    Comparing two detectors at an arbitrary shared threshold is less meaningful
    than asking what each costs to reach the same coverage, so this walks the
    ranking until the target is met.
    """
    order = np.argsort(-score)
    ys = y[order]
    cum = np.cumsum(ys)
    n_mal = max(1, int(y.sum()))
    out = {}
    for t in targets:
        need = int(np.ceil(t * n_mal))
        hit = np.where(cum >= need)[0]
        if hit.size == 0:
            out[f"{t:g}"] = {"target": t, "reached": False}
            continue
        k = int(hit[0]) + 1
        tp = int(cum[k - 1])
        out[f"{t:g}"] = {
            "target": t, "reached": True, "events_reviewed": k,
            "true_positives": tp, "false_positives": k - tp,
            "precision": round(tp / k, 5),
            "fp_per_tp": round((k - tp) / max(1, tp), 3),
        }
    return out


def marginal_cost(mc_a: dict, mc_b: dict) -> dict:
    """TABLE 3 — extra false positives fusion pays per extra malicious event."""
    out = {}
    for t in mc_a:
        a, b = mc_a[t], mc_b.get(t)
        if not b or not a.get("reached") or not b.get("reached"):
            out[t] = {"comparable": False}
            continue
        d_tp = b["true_positives"] - a["true_positives"]
        d_fp = b["false_positives"] - a["false_positives"]
        d_ev = b["events_reviewed"] - a["events_reviewed"]
        out[t] = {
            "comparable": True,
            "delta_events_reviewed": d_ev,
            "delta_true_positives": d_tp,
            "delta_false_positives": d_fp,
            "fp_per_extra_tp": (round(d_fp / d_tp, 3) if d_tp > 0 else None),
            "verdict": ("fusion cheaper" if d_ev < 0 else
                        "no-fusion cheaper" if d_ev > 0 else "equal"),
        }
    return out
