#!/usr/bin/env python3
"""PRAHARÍ SENTINEL — reusable evaluation metrics.

The metric vocabulary of the blueprint (§11), implemented once so every phase
(sequence models, graph models, fusion, calibration, robustness) reports the
SAME numbers computed the SAME way. Phase-0 uses it to re-derive the frozen
baseline; later phases use it to compare against that baseline.

Four families:
  event      — ROC-AUC, PR-AUC, recall at an FPR budget, precision at a budget
  incident   — campaign recall, purity, fragmentation, weak-signal recovery
  calibration— ECE, Brier, reliability bins (blueprint §6 / Phase 5)
  timing     — MTTD / time-to-corroboration helpers

Ground truth is an ARGUMENT here, never read from disk by this module: callers
own the labels, so nothing in the detection path can accidentally import them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

# --------------------------------------------------------------------------
# event level
# --------------------------------------------------------------------------


def threshold_at_fpr(y_true: np.ndarray, y_score: np.ndarray, fpr_budget: float) -> float:
    """Score threshold whose FPR on the benign population is <= fpr_budget.

    Computed as the (1 - budget) quantile of the BENIGN scores, which is the
    convention the frozen scenario-2/OT evaluations already use.
    """
    benign = y_score[~y_true.astype(bool)]
    if benign.size == 0:
        return float("inf")
    return float(np.quantile(benign, 1.0 - fpr_budget))


def metrics_at_threshold(y_true: np.ndarray, y_score: np.ndarray, thr: float) -> dict:
    y = y_true.astype(bool)
    pred = y_score >= thr
    tp = int(np.sum(pred & y))
    fp = int(np.sum(pred & ~y))
    fn = int(np.sum(~pred & y))
    tn = int(np.sum(~pred & ~y))
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {
        "threshold": float(thr),
        "recall": recall,
        "fpr": fpr,
        "precision": precision,
        "f1": f1,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
    }


def event_metrics(
    y_true: np.ndarray,
    y_score: np.ndarray,
    fpr_budgets: tuple[float, ...] = (0.001, 0.01, 0.05),
) -> dict:
    """Threshold-free separation + recall at operational FPR budgets."""
    y = np.asarray(y_true).astype(bool)
    s = np.asarray(y_score, dtype=float)
    out = {
        "n": int(s.size),
        "n_positive": int(y.sum()),
        "roc_auc": float(roc_auc_score(y, s)) if y.any() and not y.all() else float("nan"),
        "pr_auc": float(average_precision_score(y, s)) if y.any() else float("nan"),
    }
    for b in fpr_budgets:
        m = metrics_at_threshold(y, s, threshold_at_fpr(y, s, b))
        out[f"recall_at_{b:g}_fpr"] = m["recall"]
        out[f"detected_at_{b:g}_fpr"] = m["tp"]
        out[f"precision_at_{b:g}_fpr"] = m["precision"]
    return out


# --------------------------------------------------------------------------
# incident level
# --------------------------------------------------------------------------


def incident_metrics(
    incidents: list[dict],
    malicious: set[str],
    *,
    member_key: str = "member_event_ids",
) -> dict:
    """Campaign recall / purity / fragmentation over assembled incidents.

    `top` = the incident containing the most malicious events (the convention
    the frozen evaluators use), NOT the highest-ranked one — both are reported
    so a ranking regression is visible.
    """
    n_mal = len(malicious)
    if not incidents:
        return {
            "n_incidents": 0,
            "top_recall": 0.0,
            "top_recall_n": 0,
            "n_malicious": n_mal,
            "top_precision": 0.0,
            "top_size": 0,
            "top_rank": None,
            "rank1_recall_n": 0,
            "union_recall": 0.0,
            "fragmentation": 0,
        }

    counts = [len(set(i[member_key]) & malicious) for i in incidents]
    top_i = int(np.argmax(counts))
    top = incidents[top_i]
    members = set(top[member_key])
    tp = len(members & malicious)

    union: set = set()
    frag = 0
    for i in incidents:
        m = set(i[member_key])
        if m & malicious:
            frag += 1
        union |= m

    return {
        "n_incidents": len(incidents),
        "n_malicious": n_mal,
        "top_rank": top_i + 1,
        "top_recall_n": tp,
        "top_recall": tp / n_mal if n_mal else 0.0,
        "top_precision": tp / len(members) if members else 0.0,
        "top_size": len(members),
        "rank1_recall_n": counts[0],
        "union_recall": len(union & malicious) / n_mal if n_mal else 0.0,
        "fragmentation": frag,
    }


def weak_signal_recovery(
    event_ids: list[str],
    anomaly: np.ndarray,
    fused: np.ndarray,
    malicious: set[str],
    top_members: set[str],
    *,
    weak_below: float = 0.75,
    fused_tau: float = 0.90,
) -> dict:
    """Malicious events the point detector alone would miss, that fusion recovers."""
    weak = [
        e for e, a in zip(event_ids, anomaly) if e in malicious and float(a) < weak_below
    ]
    fmap = dict(zip(event_ids, fused))
    recovered = [
        e for e in weak if e in top_members and float(fmap.get(e, 0.0)) >= fused_tau
    ]
    return {
        "weak_signals": len(weak),
        "weak_recovered": len(recovered),
        "weak_below": weak_below,
        "fused_tau": fused_tau,
    }


# --------------------------------------------------------------------------
# calibration (blueprint §6, Phase 5)
# --------------------------------------------------------------------------


def expected_calibration_error(
    y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 10
) -> dict:
    """ECE + per-bin reliability. Scores must already be in [0,1]."""
    y = np.asarray(y_true).astype(float)
    p = np.clip(np.asarray(y_prob, dtype=float), 0.0, 1.0)
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece, bins = 0.0, []
    for lo, hi in zip(edges[:-1], edges[1:]):
        m = (p > lo) & (p <= hi) if lo > 0 else (p >= lo) & (p <= hi)
        if not m.any():
            bins.append({"lo": float(lo), "hi": float(hi), "n": 0})
            continue
        conf, acc = float(p[m].mean()), float(y[m].mean())
        ece += (m.sum() / p.size) * abs(acc - conf)
        bins.append(
            {"lo": float(lo), "hi": float(hi), "n": int(m.sum()),
             "confidence": conf, "accuracy": acc}
        )
    return {"ece": float(ece), "n_bins": n_bins, "bins": bins}


def brier_score(y_true: np.ndarray, y_prob: np.ndarray) -> float:
    y = np.asarray(y_true).astype(float)
    p = np.clip(np.asarray(y_prob, dtype=float), 0.0, 1.0)
    return float(np.mean((p - y) ** 2))


# --------------------------------------------------------------------------
# comparison against a frozen baseline
# --------------------------------------------------------------------------


class EvidenceClass(str, Enum):
    """HOW a claim is supported. Formalises the Phase-0 distinction.

    recomputed              re-derived from raw inputs by running the code
    artifact_derived        read from a stored artifact of an earlier live run;
                            reproducible only by re-running that pipeline
    external_blocked        cannot be re-derived here (absent dataset, gated
                            source, offline service) — reported, never skipped
    stochastic_distribution inherently non-deterministic (e.g. a live LLM agent);
                            supported by a DISTRIBUTION, never a fake point value
    """

    RECOMPUTED = "recomputed"
    ARTIFACT_DERIVED = "artifact_derived"
    EXTERNAL_BLOCKED = "external_blocked"
    STOCHASTIC_DISTRIBUTION = "stochastic_distribution"


@dataclass
class Observation:
    """A measurement: a point value, or a distribution over repeated runs.

    Distribution support exists so future live-agent metrics can be expressed
    honestly (mean +/- sd over n runs) instead of being flattened into a
    deterministic-looking point value. Phase 1 only needs the schema; nothing
    yet produces stochastic observations.
    """

    value: float | None = None
    mean: float | None = None
    sd: float | None = None
    n_runs: int | None = None
    minimum: float | None = None
    maximum: float | None = None
    samples: list[float] = field(default_factory=list)

    @classmethod
    def point(cls, v: float) -> "Observation":
        return cls(value=float(v))

    @classmethod
    def distribution(cls, samples: list[float]) -> "Observation":
        import statistics as _st

        s = [float(x) for x in samples]
        if not s:
            return cls()
        return cls(
            value=_st.mean(s),
            mean=_st.mean(s),
            sd=_st.pstdev(s) if len(s) > 1 else 0.0,
            n_runs=len(s),
            minimum=min(s),
            maximum=max(s),
            samples=s,
        )

    @property
    def is_distribution(self) -> bool:
        return self.n_runs is not None

    @property
    def central(self) -> float | None:
        """The value compared against a claim: the mean for a distribution."""
        return self.mean if self.is_distribution else self.value

    def to_dict(self) -> dict:
        if not self.is_distribution:
            return {"value": self.value}
        return {
            "value": self.value,
            "mean": self.mean,
            "sd": self.sd,
            "n_runs": self.n_runs,
            "min": self.minimum,
            "max": self.maximum,
        }


@dataclass
class Claim:
    """A published number, its tolerance, its evidence class, and its source."""

    key: str
    published: float
    tolerance: float = 0.0
    unit: str = ""
    source: str = ""
    note: str = ""
    evidence: str = EvidenceClass.RECOMPUTED.value


@dataclass
class ClaimResult:
    claim: Claim
    observed: float | None
    status: str  # MATCH | DRIFT | BLOCKED
    detail: str = ""
    observation: Observation | None = None
    evidence: str = EvidenceClass.RECOMPUTED.value

    @property
    def delta(self) -> float | None:
        if self.observed is None:
            return None
        return self.observed - self.claim.published


def check_claim(
    claim: Claim,
    observed: float | Observation | None,
    detail: str = "",
    *,
    evidence: str | None = None,
) -> ClaimResult:
    ev = evidence or claim.evidence
    if observed is None:
        return ClaimResult(
            claim, None, "BLOCKED", detail,
            evidence=EvidenceClass.EXTERNAL_BLOCKED.value
            if ev == EvidenceClass.RECOMPUTED.value
            else ev,
        )
    obs = observed if isinstance(observed, Observation) else Observation.point(float(observed))
    central = obs.central
    if central is None:
        return ClaimResult(claim, None, "BLOCKED", detail or "empty observation",
                           observation=obs, evidence=ev)
    ok = abs(central - claim.published) <= claim.tolerance
    return ClaimResult(
        claim, float(central), "MATCH" if ok else "DRIFT", detail,
        observation=obs, evidence=ev,
    )


@dataclass
class ExperimentResult:
    """One re-derivation: its raw metrics plus the claims it was asked to verify."""

    experiment_id: str
    status: str = "OK"
    metrics: dict = field(default_factory=dict)
    claims: list[ClaimResult] = field(default_factory=list)
    blocked_reason: str = ""
    duration_s: float = 0.0

    def to_dict(self) -> dict:
        return {
            "experiment_id": self.experiment_id,
            "status": self.status,
            "blocked_reason": self.blocked_reason,
            "duration_s": round(self.duration_s, 3),
            "metrics": self.metrics,
            "claims": [
                {
                    "key": c.claim.key,
                    "published": c.claim.published,
                    "observed": c.observed,
                    "delta": c.delta,
                    "tolerance": c.claim.tolerance,
                    "status": c.status,
                    "evidence": c.evidence,
                    "observation": c.observation.to_dict() if c.observation else None,
                    "unit": c.claim.unit,
                    "source": c.claim.source,
                    "detail": c.detail,
                }
                for c in self.claims
            ],
        }
