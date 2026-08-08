#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 2 — temporal representation experiments.

Runs the ladder (A1 classical, A2a MLP control, A2a' lag-1, A2b GRU, A2c LSTM,
A2d Transformer) on HAI 21.03 under a strictly chronological temporal split,
with train-only preprocessing and label-free checkpoint selection.

  python scripts/phase2_experiment.py smoke              # 1 seed, 2 epochs
  python scripts/phase2_experiment.py run --seeds 42,1,7,13,2024
  python scripts/phase2_experiment.py run --shuffle-context   # temporal ablation
  python scripts/phase2_experiment.py seqlen --lengths 8,32,64,128

Every run writes an IMMUTABLE manifest to experiments/phase2/runs/ keyed by a
content hash of (git revision, dataset/split/window hashes, model config, train
config, seed). An existing manifest is never overwritten.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.datasets.adapters.hai import HAIAdapter  # noqa: E402
from packages.datasets.fingerprint import (  # noqa: E402
    fingerprint_dataset,
    hash_schema,
    sha256_json,
)
from packages.datasets.splits import temporal_group_cutoff, validate_split  # noqa: E402
from packages.datasets.windows import (  # noqa: E402
    build_windows,
    finalise_spec,
    validate_windows,
)
from packages.evaluation.metrics import (  # noqa: E402
    brier_score,
    event_metrics,
    expected_calibration_error,
    metrics_at_threshold,
)
from packages.evaluation.provenance import git_provenance, library_versions  # noqa: E402

RUNS_DIR = _REPO_ROOT / "experiments" / "phase2" / "runs"
SUMMARY_DIR = _REPO_ROOT / "experiments" / "phase2"

DEFAULT_SEEDS = (42, 1, 7, 13, 2024)
DEFAULT_L = 32
FPR_BUDGETS = (0.001, 0.01, 0.05)

#: The declared HAI temporal protocol. test1/test2 chronologically PRECEDE
#: train1 and are excluded; train1 is truncated at test3's start to remove the
#: twelve-hour capture overlap.
HAI_ASSIGNMENT = {"train1": "train", "test3": "val", "test4": "test", "test5": "test"}
HAI_TRUNCATE_AT = "2020-07-13 00:00:00"


# --------------------------------------------------------------------------
def build_context(context_length: int = DEFAULT_L, stride: int = 1) -> dict:
    """Canonical dataset + temporal split + windows + train-only preprocessing."""
    from packages.research.experiment import Preprocessor

    ad = HAIAdapter()
    ds = ad.build()
    fp = fingerprint_dataset(ds).to_dict()

    split = temporal_group_cutoff(
        ds.frame["event_id"], ds.frame["timestamp"], ds.frame["source_file"],
        dataset_id=ds.identity.dataset_id,
        assignment=HAI_ASSIGNMENT,
        truncate_at=HAI_TRUNCATE_AT,
        truncate_groups={"train1"},
        note=("test1/test2 chronologically precede train1 and are excluded; "
              "train1 truncated at test3's start to remove the capture overlap"),
    )
    problems = validate_split(split)
    if problems:
        raise SystemExit(f"invalid split: {problems}")

    pos_of = {r: i for i, r in enumerate(ds.frame["event_id"].astype(str))}
    train_pos = np.array([pos_of[i] for i in split.assignments["train"]], dtype=np.int64)

    pre = Preprocessor.fit(ds.frame, ds.schema.model_columns, train_pos)
    matrix = pre.transform(ds.frame)

    ws = build_windows(
        ds, split,
        context_length=context_length, stride=stride,
        group_key="source_file",
        objective="reconstruct" if context_length == 0 else "next_step",
        feature_columns=pre.keep_columns,
        matrix=matrix,
    )
    ws = finalise_spec(
        ws,
        canonical_sha256=fp["canonical_sha256"],
        feature_schema_sha256=hash_schema(ds.schema),
    )
    wp = validate_windows(ws, ds)
    if wp:
        raise SystemExit(f"invalid windows: {wp}")

    return {
        "ds": ds, "split": split, "fingerprint": fp,
        "preprocessor": pre, "windows": ws,
        "labels": {s: ws.labels_for(ds, s) for s in ("val", "test")},
    }


def _calibrate(val_scores: np.ndarray, val_y: np.ndarray, test_scores: np.ndarray) -> np.ndarray:
    """Map raw errors to [0,1] with the empirical CDF of VALIDATION-BENIGN scores.

    Monotone, so it cannot change ROC/PR; it makes Brier/ECE meaningful. Fit on
    validation only — the test split is never consulted.
    """
    ref = np.sort(val_scores[val_y == 0])
    if ref.size == 0:
        ref = np.sort(val_scores)
    return np.clip(np.searchsorted(ref, test_scores, side="right") / max(1, ref.size), 0.0, 1.0)


def evaluate(val_scores, val_y, test_scores, test_y) -> dict:
    """Threshold-free metrics + operating points TRANSFERRED FROM VALIDATION."""
    out = {
        "threshold_free": {
            k: v for k, v in event_metrics(test_y, test_scores, fpr_budgets=()).items()
        }
    }
    ops = {}
    benign = val_scores[val_y == 0]
    for b in FPR_BUDGETS:
        thr = float(np.quantile(benign, 1.0 - b)) if benign.size else float("inf")
        m = metrics_at_threshold(test_y.astype(bool), test_scores, thr)
        ops[f"{b:g}"] = {
            "target_fpr": b,
            "threshold_from": "validation benign quantile",
            "achieved_fpr": round(m["fpr"], 5),
            "recall": round(m["recall"], 5),
            "precision": round(m["precision"], 5),
            "tp": m["tp"], "fp": m["fp"], "fn": m["fn"],
        }
    out["operating_points"] = ops

    # FAIR OPERATING POINT: threshold chosen so the achieved TEST FPR equals the
    # budget exactly. This isolates RANKING QUALITY from calibration transfer.
    # It is oracle-calibrated (it uses the test benign score distribution) and is
    # reported SEPARATELY from the deployable numbers above — never mixed.
    fair = {}
    tb = test_scores[test_y == 0]
    for b in FPR_BUDGETS:
        thr = float(np.quantile(tb, 1.0 - b)) if tb.size else float("inf")
        m = metrics_at_threshold(test_y.astype(bool), test_scores, thr)
        fair[f"{b:g}"] = {
            "target_fpr": b,
            "threshold_from": "TEST benign quantile (oracle calibration)",
            "achieved_fpr": round(m["fpr"], 5),
            "recall": round(m["recall"], 5),
            "precision": round(m["precision"], 5),
            "tp": m["tp"], "fp": m["fp"],
        }
    out["fair_operating_points"] = fair

    # EQUAL ALERT BUDGET: the top-K scoring windows, K fixed across models.
    budgets = {}
    n = len(test_scores)
    order = np.argsort(-test_scores)
    for frac in (0.001, 0.01, 0.05):
        k = max(1, int(round(n * frac)))
        hit = int(test_y[order[:k]].sum())
        budgets[f"{frac:g}"] = {
            "alerts": k,
            "true_positives": hit,
            "recall": round(hit / max(1, int(test_y.sum())), 5),
            "precision": round(hit / k, 5),
        }
    out["equal_alert_budget"] = budgets

    p = _calibrate(val_scores, val_y, test_scores)
    out["calibration"] = {
        "brier": round(brier_score(test_y, p), 6),
        "ece": round(expected_calibration_error(test_y, p)["ece"], 6),
        "note": "scores mapped by the validation-benign empirical CDF (monotone)",
    }
    return out


def run_classical(ctx: dict, seed: int) -> dict:
    """A1 — the existing classical core (IForest + ECOD) on the same data.

    PRAHARÍ's novelty features are host-behavioural and do not apply to ICS
    process variables, so A1 here is the unsupervised MODEL ENSEMBLE core,
    exactly as the CIC benchmark uses it.
    """
    from pyod.models.ecod import ECOD
    from pyod.models.iforest import IForest

    ws = ctx["windows"]
    X = ws.matrix
    tr = ws.targets["train"]
    t0 = time.perf_counter()
    models = {
        "IForest": IForest(n_estimators=200, random_state=seed).fit(X[tr]),
        "ECOD": ECOD().fit(X[tr]),
    }
    train_seconds = time.perf_counter() - t0
    stats = {n: (m.decision_scores_.mean(), m.decision_scores_.std() + 1e-9)
             for n, m in models.items()}

    def score(idx):
        zs = []
        for n, m in models.items():
            mu, sd = stats[n]
            zs.append((m.decision_function(X[idx]) - mu) / sd)
        return np.mean(zs, axis=0)

    val_s = score(ws.targets["val"])
    t1 = time.perf_counter()
    test_s = score(ws.targets["test"])
    infer = time.perf_counter() - t1

    return {
        "val_scores": val_s, "test_scores": test_s,
        "model": {"name": "A1_iforest_ecod", "kind": "classical",
                  "n_features": int(X.shape[1]), "context_length": 0},
        "train": {"seed": seed},
        "selected_epoch": None,
        "selection_criterion": "n/a (no checkpointing)",
        "efficiency": {
            "trainable_parameters": 0,
            "model_size_bytes": 0,
            "train_seconds": round(train_seconds, 2),
            "inference_seconds_test": round(infer, 3),
            "windows_per_second_test": round(len(test_s) / max(1e-9, infer), 1),
            "note": "tree ensemble + ECDF; parameter count not comparable to a neural net",
        },
    }


def manifest_key(payload: dict) -> str:
    return sha256_json(payload)[:16]


def run_one(ctx: dict, mcfg, tcfg, *, tag: str) -> dict:
    from packages.research.experiment import train_model

    git = git_provenance(_REPO_ROOT)
    ws = ctx["windows"]
    ident = {
        "git_revision": git["revision"],
        "dataset_id": ctx["ds"].identity.dataset_id,
        "adapter_version": ctx["ds"].identity.adapter_version,
        "raw_sha256": ctx["fingerprint"]["raw_sha256"],
        "canonical_sha256": ctx["fingerprint"]["canonical_sha256"],
        "split_sha256": ctx["split"].sha256,
        "window_sha256": ws.sha256,
        "feature_schema_sha256": ws.spec.feature_schema_sha256,
        "model": mcfg.to_dict() if hasattr(mcfg, "to_dict") else mcfg,
        "train": tcfg.to_dict() if hasattr(tcfg, "to_dict") else tcfg,
        "tag": tag,
    }
    key = manifest_key(ident)
    path = RUNS_DIR / f"{tag}_{ident['model']['name']}_s{ident['train'].get('seed')}_{key}.json"
    if path.exists():
        return json.loads(path.read_text())

    if ident["model"]["kind"] == "classical":
        res = run_classical(ctx, ident["train"]["seed"])
    else:
        res = train_model(ws, mcfg, tcfg)

    metrics = evaluate(
        res["val_scores"], ctx["labels"]["val"],
        res["test_scores"], ctx["labels"]["test"],
    )
    doc = {
        "identity": ident,
        "provenance": {
            "git": git,
            "libraries": library_versions(),
            "preprocessing": ctx["preprocessor"].to_dict(),
            "window_spec": ws.spec.to_dict(),
            "window_sizes": {k: int(len(v)) for k, v in ws.targets.items()},
            "split_config": ctx["split"].config,
        },
        "selected_epoch": res.get("selected_epoch"),
        "selection_criterion": res.get("selection_criterion"),
        "history": res.get("history", []),
        "efficiency": res["efficiency"],
        "metrics": metrics,
    }
    RUNS_DIR.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, default=str))
    doc["_path"] = str(path)
    return doc


# --------------------------------------------------------------------------
def cmd_run(args) -> int:
    from packages.research.experiment import TrainConfig
    from packages.research.models import ladder

    ctx = build_context(context_length=args.length, stride=args.stride)
    ws = ctx["windows"]
    n_feat = ws.matrix.shape[1]
    print(f"\nHAI temporal protocol  L={args.length} stride={args.stride}")
    print(f"  features kept        : {n_feat} "
          f"(dropped {len(ctx['preprocessor'].dropped_constant)} constant-in-TRAIN)")
    print(f"  split sha256         : {ctx['split'].sha256[:32]}")
    print(f"  window sha256        : {ws.sha256[:32]}")
    for s in ("train", "val", "test"):
        y = ctx["labels"].get(s)
        att = f" attacks={int(y.sum())} ({y.mean() * 100:.2f}%)" if y is not None else ""
        print(f"  {s:5} windows        : {len(ws.targets[s]):>7}{att}")

    seeds = [int(s) for s in args.seeds.split(",")]
    tag = args.tag or (
        "shuffled" if args.shuffle_context
        else "shuffled_eval" if getattr(args, "shuffle_eval_only", False)
        else "main"
    )
    cfgs = ladder(n_feat, args.length)
    if args.models:
        want = set(args.models.split(","))
        cfgs = [c for c in cfgs if c.name in want or c.kind in want]

    rows = []
    if args.include_classical and not args.shuffle_context and not getattr(args, "shuffle_eval_only", False):
        for seed in seeds[:1]:  # A1 is deterministic given the seed; one suffices
            doc = run_one(ctx, {"name": "A1_iforest_ecod", "kind": "classical",
                                "n_features": n_feat, "context_length": 0},
                          {"seed": seed}, tag=tag)
            rows.append(doc)
            _print_row(doc)

    for cfg in cfgs:
        for seed in seeds:
            tcfg = TrainConfig(
                epochs=args.epochs, batch_size=args.batch_size, lr=args.lr,
                seed=seed, train_stride=args.train_stride,
                shuffle_context=args.shuffle_context,
                shuffle_eval_only=getattr(args, "shuffle_eval_only", False),
            )
            doc = run_one(ctx, cfg, tcfg, tag=tag)
            rows.append(doc)
            _print_row(doc)

    out = SUMMARY_DIR / f"summary_{tag}_L{args.length}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps([_compact(d) for d in rows], indent=2, default=str))
    print(f"\n  wrote {out}\n")
    return 0


def _compact(doc: dict) -> dict:
    m = doc["metrics"]
    return {
        "model": doc["identity"]["model"]["name"],
        "kind": doc["identity"]["model"]["kind"],
        "seed": doc["identity"]["train"].get("seed"),
        "tag": doc["identity"]["tag"],
        "context_length": doc["identity"]["model"].get("context_length"),
        "shuffle_context": doc["identity"]["train"].get("shuffle_context", False),
        "shuffle_eval_only": doc["identity"]["train"].get("shuffle_eval_only", False),
        "roc_auc": m["threshold_free"]["roc_auc"],
        "pr_auc": m["threshold_free"]["pr_auc"],
        "operating_points": m["operating_points"],
        "fair_operating_points": m["fair_operating_points"],
        "equal_alert_budget": m["equal_alert_budget"],
        "calibration": m["calibration"],
        "efficiency": doc["efficiency"],
        "selected_epoch": doc.get("selected_epoch"),
        "window_sha256": doc["identity"]["window_sha256"],
        "split_sha256": doc["identity"]["split_sha256"],
    }


def _print_row(doc: dict) -> None:
    c = _compact(doc)
    op1 = c["operating_points"]["0.01"]
    print(f"    {c['model']:<18} seed={c['seed']:<5} "
          f"ROC={c['roc_auc']:.4f} PR={c['pr_auc']:.4f} "
          f"R@1%={op1['recall']:.3f} P@1%={op1['precision']:.3f} "
          f"params={c['efficiency']['trainable_parameters']:>6} "
          f"{c['efficiency']['train_seconds']:>6.1f}s")


def cmd_seqlen(args) -> int:
    from packages.research.experiment import TrainConfig
    from packages.research.models import ModelConfig

    lengths = [int(x) for x in args.lengths.split(",")]
    seeds = [int(s) for s in args.seeds.split(",")]
    rows = []
    for L in lengths:
        ctx = build_context(context_length=L, stride=args.stride)
        n_feat = ctx["windows"].matrix.shape[1]
        for kind, name, hidden in (("gru", "A2b_gru", 64), ("transformer", "A2d_transformer", 64)):
            for seed in seeds:
                cfg = ModelConfig(name, kind, n_feat, L, hidden=hidden,
                                  layers=2 if kind == "transformer" else 1)
                tcfg = TrainConfig(epochs=args.epochs, seed=seed,
                                   train_stride=args.train_stride)
                doc = run_one(ctx, cfg, tcfg, tag=f"seqlen{L}")
                rows.append(doc)
                _print_row(doc)
    out = SUMMARY_DIR / "summary_seqlen.json"
    out.write_text(json.dumps([_compact(d) for d in rows], indent=2, default=str))
    print(f"\n  wrote {out}\n")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="SENTINEL Phase 2 experiments.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--seeds", default=",".join(map(str, DEFAULT_SEEDS)))
        p.add_argument("--length", type=int, default=DEFAULT_L)
        p.add_argument("--stride", type=int, default=1)
        p.add_argument("--train-stride", type=int, default=1)
        p.add_argument("--epochs", type=int, default=8)
        p.add_argument("--batch-size", type=int, default=512)
        p.add_argument("--lr", type=float, default=1e-3)
        p.add_argument("--models", default="")
        p.add_argument("--tag", default="")
        p.add_argument("--shuffle-context", action="store_true")
        p.add_argument("--shuffle-eval-only", action="store_true")
        p.add_argument("--include-classical", action="store_true", default=True)

    p = sub.add_parser("run")
    common(p)
    p.set_defaults(fn=cmd_run)

    p = sub.add_parser("smoke")
    common(p)
    p.set_defaults(fn=cmd_run, seeds="42", epochs=2, train_stride=8, tag="smoke")

    p = sub.add_parser("seqlen")
    p.add_argument("--lengths", default="8,32,64,128")
    p.add_argument("--seeds", default="42,1,7")
    p.add_argument("--stride", type=int, default=1)
    p.add_argument("--train-stride", type=int, default=4)
    p.add_argument("--epochs", type=int, default=6)
    p.set_defaults(fn=cmd_seqlen)

    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
