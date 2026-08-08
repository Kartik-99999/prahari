#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 2 — aggregate seed distributions into report tables.

Reads the per-run summaries written by `phase2_experiment.py` and prints (and
persists) the tables the phase documentation needs:

  1. headline event-level metrics, mean +/- sd over seeds
  2. deployable operating points (threshold transferred from validation)
  3. fair operating points (equal achieved test FPR) and equal alert budget
  4. efficiency
  5. the temporal-necessity ablation: normal vs shuffled context
  6. sequence-length sensitivity

Distributions, never a single lucky seed.
"""

from __future__ import annotations

import argparse
import json
import statistics as st
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
PHASE2 = _REPO_ROOT / "experiments" / "phase2"

ORDER = [
    "A1_iforest_ecod",
    "A2a_mlp_ae",
    "A2a_mlp_lag1",
    "A2b_gru",
    "A2c_lstm",
    "A2d_transformer",
]


def load(name: str) -> list[dict]:
    p = PHASE2 / name
    return json.loads(p.read_text()) if p.exists() else []


def agg(rows: list[dict], key) -> dict:
    vals = [key(r) for r in rows if key(r) is not None]
    if not vals:
        return {}
    return {
        "mean": st.mean(vals),
        "sd": st.pstdev(vals) if len(vals) > 1 else 0.0,
        "median": st.median(vals),
        "min": min(vals),
        "max": max(vals),
        "n": len(vals),
    }


def by_model(rows: list[dict]) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for r in rows:
        out.setdefault(r["model"], []).append(r)
    return {k: out[k] for k in ORDER if k in out} | {
        k: v for k, v in out.items() if k not in ORDER
    }


def fmt(a: dict, prec: int = 4) -> str:
    if not a:
        return "     -    "
    return f"{a['mean']:.{prec}f}±{a['sd']:.{prec}f}"


def table_headline(rows: list[dict]) -> list[str]:
    lines = [
        f"  {'model':<18}{'ROC-AUC':>16}{'PR-AUC':>16}{'Brier':>12}{'ECE':>10}{'seeds':>7}",
        "  " + "-" * 79,
    ]
    for m, rs in by_model(rows).items():
        roc = agg(rs, lambda r: r["roc_auc"])
        pr = agg(rs, lambda r: r["pr_auc"])
        br = agg(rs, lambda r: r["calibration"]["brier"])
        ec = agg(rs, lambda r: r["calibration"]["ece"])
        lines.append(
            f"  {m:<18}{fmt(roc):>16}{fmt(pr):>16}"
            f"{br.get('mean', float('nan')):>12.4f}{ec.get('mean', float('nan')):>10.4f}"
            f"{roc.get('n', 0):>7}"
        )
    return lines


def table_ops(rows: list[dict], field: str, title: str) -> list[str]:
    lines = [f"  {title}", f"  {'model':<18}" + "".join(
        f"{b:>26}" for b in ("0.1% FPR", "1% FPR", "5% FPR")
    ), "  " + "-" * 96]
    for m, rs in by_model(rows).items():
        cells = []
        for b in ("0.001", "0.01", "0.05"):
            rec = agg(rs, lambda r, b=b: r[field][b]["recall"])
            prec = agg(rs, lambda r, b=b: r[field][b]["precision"])
            fpr = agg(rs, lambda r, b=b: r[field][b].get("achieved_fpr"))
            cells.append(
                f"  R={rec.get('mean', 0):.3f} P={prec.get('mean', 0):.3f}"
                + (f" f={fpr['mean']:.4f}" if fpr else "")
            )
        lines.append(f"  {m:<18}" + "".join(f"{c:>26}" for c in cells))
    return lines


def table_budget(rows: list[dict]) -> list[str]:
    lines = [
        "  EQUAL ALERT BUDGET (top-K windows, K identical across models)",
        f"  {'model':<18}{'K=0.1%':>22}{'K=1%':>22}{'K=5%':>22}",
        "  " + "-" * 84,
    ]
    for m, rs in by_model(rows).items():
        cells = []
        for b in ("0.001", "0.01", "0.05"):
            rec = agg(rs, lambda r, b=b: r["equal_alert_budget"][b]["recall"])
            prec = agg(rs, lambda r, b=b: r["equal_alert_budget"][b]["precision"])
            cells.append(f"R={rec.get('mean', 0):.3f} P={prec.get('mean', 0):.3f}")
        lines.append(f"  {m:<18}" + "".join(f"{c:>22}" for c in cells))
    return lines


def table_efficiency(rows: list[dict]) -> list[str]:
    lines = [
        f"  {'model':<18}{'params':>10}{'size KB':>10}{'train s':>10}"
        f"{'win/s':>10}{'p50 ms':>9}{'p95 ms':>9}{'RSS MB':>9}",
        "  " + "-" * 85,
    ]
    for m, rs in by_model(rows).items():
        e = [r["efficiency"] for r in rs]
        g = lambda k: st.mean([x[k] for x in e if x.get(k) is not None]) if any(  # noqa: E731
            x.get(k) is not None for x in e
        ) else float("nan")
        lines.append(
            f"  {m:<18}{int(g('trainable_parameters')):>10}"
            f"{g('model_size_bytes') / 1024:>10.1f}{g('train_seconds'):>10.1f}"
            f"{g('windows_per_second_test'):>10.0f}"
            f"{g('p50_latency_ms_per_window'):>9.4f}{g('p95_latency_ms_per_window'):>9.4f}"
            f"{g('peak_rss_mb'):>9.0f}"
        )
    return lines


def table_shuffle(main: list[dict], shuf: list[dict]) -> list[str]:
    lines = [
        "  TEMPORAL NECESSITY — normal vs shuffled context (same values, order destroyed)",
        f"  {'model':<18}{'ROC normal':>16}{'ROC shuffled':>16}{'delta':>10}"
        f"{'PR normal':>14}{'PR shuffled':>14}{'delta':>10}",
        "  " + "-" * 100,
    ]
    m_by, s_by = by_model(main), by_model(shuf)
    for m in m_by:
        if m not in s_by:
            continue
        rn = agg(m_by[m], lambda r: r["roc_auc"])
        rs = agg(s_by[m], lambda r: r["roc_auc"])
        pn = agg(m_by[m], lambda r: r["pr_auc"])
        ps = agg(s_by[m], lambda r: r["pr_auc"])
        lines.append(
            f"  {m:<18}{fmt(rn):>16}{fmt(rs):>16}{rs['mean'] - rn['mean']:>+10.4f}"
            f"{fmt(pn):>14}{fmt(ps):>14}{ps['mean'] - pn['mean']:>+10.4f}"
        )
    if "A2a_mlp_ae" in m_by:
        a = agg(m_by["A2a_mlp_ae"], lambda r: r["roc_auc"])
        lines.append(f"\n  reference — non-temporal MLP control ROC: {fmt(a)}")
    return lines


def table_seqlen(rows: list[dict]) -> list[str]:
    lines = [
        "  SEQUENCE-LENGTH SENSITIVITY",
        f"  {'model':<18}{'L':>6}{'ROC-AUC':>16}{'PR-AUC':>16}{'train s':>10}",
        "  " + "-" * 68,
    ]
    grouped: dict[tuple, list[dict]] = {}
    for r in rows:
        grouped.setdefault((r["model"], r["context_length"]), []).append(r)
    for (m, L), rs in sorted(grouped.items(), key=lambda kv: (kv[0][0], kv[0][1])):
        roc = agg(rs, lambda r: r["roc_auc"])
        pr = agg(rs, lambda r: r["pr_auc"])
        tr = agg(rs, lambda r: r["efficiency"]["train_seconds"])
        lines.append(f"  {m:<18}{L:>6}{fmt(roc):>16}{fmt(pr):>16}"
                     f"{tr.get('mean', float('nan')):>10.1f}")
    return lines


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--length", type=int, default=32)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    main_rows = load(f"summary_main_L{args.length}.json")
    shuf_rows = load(f"summary_shuffled_L{args.length}.json")
    seq_rows = load("summary_seqlen.json")

    blocks: list[str] = []
    if main_rows:
        blocks += ["", "=" * 100, "  1. HEADLINE EVENT-LEVEL METRICS (mean ± sd over seeds)", "=" * 100]
        blocks += table_headline(main_rows)
        blocks += ["", "=" * 100,
                   "  2. DEPLOYABLE OPERATING POINTS — threshold transferred from VALIDATION",
                   "=" * 100]
        blocks += table_ops(main_rows, "operating_points", "(this is what a SOC would actually get)")
        blocks += ["", "=" * 100,
                   "  3. FAIR OPERATING POINTS — equal ACHIEVED test FPR (oracle calibration)",
                   "=" * 100]
        blocks += table_ops(main_rows, "fair_operating_points", "(isolates ranking quality from calibration transfer)")
        blocks += [""] + table_budget(main_rows)
        blocks += ["", "=" * 100, "  4. EFFICIENCY", "=" * 100]
        blocks += table_efficiency(main_rows)
    if main_rows and shuf_rows:
        blocks += ["", "=" * 100, "  5. TEMPORAL-ORDER ABLATION", "=" * 100]
        blocks += table_shuffle(main_rows, shuf_rows)
    if seq_rows:
        blocks += ["", "=" * 100, "  6. SEQUENCE LENGTH", "=" * 100]
        blocks += table_seqlen(seq_rows)

    text = "\n".join(blocks) + "\n"
    print(text)
    out = Path(args.out) if args.out else PHASE2 / "REPORT.txt"
    out.write_text(text)
    print(f"  wrote {out}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
