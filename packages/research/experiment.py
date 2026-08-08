#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 2 — the experiment harness.

RESEARCH ONLY (imports torch). Nothing in `services/` may import this.

Protocol, and the reasons for each choice:

  preprocessing   Constant-column removal and standardisation are fit on TRAIN
                  ROWS ONLY. This is the deliberate correction of the historical
                  CIC behaviour (which selected columns using statistics over all
                  rows including test); that quirk is preserved for reproduction
                  in the CIC adapter and is NOT propagated here.

  objective       Self-supervised. Sequence models predict row t from rows
                  [t-L, t-1]; the non-temporal control reconstructs row t through
                  a bottleneck. No label is ever an input.

  checkpointing   Selected on VALIDATION LOSS, which is label-free. Using
                  validation AUC would let ground truth choose the model; using
                  test anything would be indefensible.

  threshold       Chosen on VALIDATION at a target FPR, then applied unchanged
                  to test.

  test            Scored exactly once, after everything else is frozen.

Anomaly score for every model is the per-row mean squared prediction error, so
scores are comparable across the ladder and feed the Phase 0/1 metric vocabulary
unchanged.
"""

from __future__ import annotations

import os
import platform
import time
from dataclasses import dataclass, field, replace

import numpy as np
import torch
import torch.nn as nn

from packages.datasets.windows import WindowSet
from packages.research.models import (
    ModelConfig,
    build_model,
    count_parameters,
    model_size_bytes,
)


@dataclass
class TrainConfig:
    epochs: int = 8
    batch_size: int = 512
    lr: float = 1e-3
    weight_decay: float = 0.0
    seed: int = 42
    train_stride: int = 1
    early_stop_patience: int = 3
    max_train_windows: int | None = None
    shuffle_context: bool = False       # shuffle during BOTH training and scoring:
                                        # "is temporal order necessary for the task?"
    shuffle_eval_only: bool = False     # train in normal order, SCORE shuffled:
                                        # "did THIS trained model use temporal order?"
                                        # This is the literal temporal-necessity test.

    def to_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class Preprocessor:
    """Column selection + standardisation, FIT ON TRAIN ROWS ONLY."""

    keep_columns: list[str] = field(default_factory=list)
    mean: np.ndarray | None = None
    scale: np.ndarray | None = None
    dropped_constant: list[str] = field(default_factory=list)
    fitted_on_rows: int = 0

    @classmethod
    def fit(cls, frame, columns: list[str], train_positions: np.ndarray) -> "Preprocessor":
        sub = frame.iloc[train_positions][columns]
        nun = sub.nunique()
        keep = [c for c in columns if nun[c] > 1]
        dropped = [c for c in columns if nun[c] <= 1]
        arr = sub[keep].to_numpy(dtype=np.float64)
        mean = arr.mean(axis=0)
        scale = arr.std(axis=0)
        scale[scale < 1e-8] = 1.0
        return cls(
            keep_columns=keep,
            mean=mean,
            scale=scale,
            dropped_constant=dropped,
            fitted_on_rows=int(len(train_positions)),
        )

    def transform(self, frame) -> np.ndarray:
        arr = frame[self.keep_columns].to_numpy(dtype=np.float64)
        out = (arr - self.mean) / self.scale
        return np.clip(out, -50.0, 50.0).astype(np.float32)

    def to_dict(self) -> dict:
        return {
            "n_input_columns": len(self.keep_columns) + len(self.dropped_constant),
            "n_kept_columns": len(self.keep_columns),
            "dropped_constant_in_train": self.dropped_constant,
            "fitted_on_rows": self.fitted_on_rows,
            "fit_scope": "TRAIN ROWS ONLY",
            "clip": 50.0,
        }


def set_seed(seed: int) -> None:
    torch.manual_seed(seed)
    np.random.seed(seed)
    torch.use_deterministic_algorithms(True, warn_only=True)


def _peak_rss_mb() -> float:
    try:
        import resource

        v = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        # macOS reports bytes, Linux kilobytes
        return v / (1024 * 1024) if platform.system() == "Darwin" else v / 1024
    except Exception:
        return float("nan")


def _batches(n: int, bs: int, rng: np.random.Generator | None = None):
    idx = np.arange(n)
    if rng is not None:
        rng.shuffle(idx)
    for i in range(0, n, bs):
        yield idx[i : i + bs]


def _slice_context(x: np.ndarray, y: np.ndarray, kind: str) -> np.ndarray:
    """Give each architecture the context it is defined to see.

    CRITICAL for fairness: every model in the ladder is evaluated on the SAME
    target rows, produced by one WindowSet built at the maximum context length.
    Building a separate WindowSet per model would drop a different number of
    leading rows per segment and the ladder would be scored on different test
    sets — an invisible confound.

      mlp_ae     input is the TARGET row itself (reconstruction, no context)
      mlp_lag1   input is the single most recent context step
      sequence   input is the full context window
    """
    if kind == "mlp_ae":
        return y
    if kind == "mlp_lag1":
        return x[:, -1:, :]
    return x


def _prepare(ws: WindowSet, positions: np.ndarray, shuffle_context: bool,
             rng: np.random.Generator | None, kind: str = "sequence"):
    x, y = ws.gather(positions)
    if shuffle_context and x.ndim == 3 and x.shape[1] > 1:
        # ABLATION: permute the order of context steps INDEPENDENTLY per window,
        # keeping the exact same values. If a model's score is unchanged, it was
        # not using temporal order.
        g = rng if rng is not None else np.random.default_rng(0)
        perm = np.argsort(g.random(x.shape[:2]), axis=1)
        x = np.take_along_axis(x, perm[:, :, None], axis=1)
    xin = _slice_context(x, y, kind)
    return (
        torch.from_numpy(np.ascontiguousarray(xin)),
        torch.from_numpy(np.ascontiguousarray(y)),
    )


@torch.no_grad()
def score_split(
    model: nn.Module, ws: WindowSet, split: str, cfg: TrainConfig, kind: str = "sequence"
) -> tuple[np.ndarray, float, dict]:
    """Per-window anomaly score = mean squared prediction error at the target row."""
    model.eval()
    tgt = ws.targets[split]
    scores = np.empty(len(tgt), dtype=np.float64)
    total, seen = 0.0, 0
    rng = np.random.default_rng(cfg.seed + 991) if cfg.shuffle_context else None
    lat: list[float] = []
    for sl in _batches(len(tgt), cfg.batch_size):
        x, y = _prepare(ws, tgt[sl], cfg.shuffle_context, rng, kind)
        t0 = time.perf_counter()
        pred = model(x)
        lat.append((time.perf_counter() - t0) * 1000.0 / max(1, len(sl)))
        err = ((pred - y) ** 2).mean(dim=1)
        scores[sl] = err.detach().numpy()
        total += float(err.sum())
        seen += len(sl)
    timing = {
        "p50_latency_ms_per_window": float(np.percentile(lat, 50)) if lat else float("nan"),
        "p95_latency_ms_per_window": float(np.percentile(lat, 95)) if lat else float("nan"),
    }
    return scores, total / max(1, seen), timing


def train_model(
    ws: WindowSet,
    mcfg: ModelConfig,
    tcfg: TrainConfig,
) -> dict:
    """Train on TRAIN, select the checkpoint on VAL LOSS (label-free), score TEST once."""
    set_seed(tcfg.seed)
    model = build_model(mcfg)
    opt = torch.optim.Adam(model.parameters(), lr=tcfg.lr, weight_decay=tcfg.weight_decay)
    loss_fn = nn.MSELoss()

    train_t = ws.targets["train"]
    if tcfg.train_stride > 1:
        train_t = train_t[:: tcfg.train_stride]
    if tcfg.max_train_windows and len(train_t) > tcfg.max_train_windows:
        train_t = train_t[: tcfg.max_train_windows]

    rng = np.random.default_rng(tcfg.seed)
    ctx_rng = np.random.default_rng(tcfg.seed + 7) if tcfg.shuffle_context else None

    best = {"val_loss": float("inf"), "epoch": -1, "state": None}
    history: list[dict] = []
    t_start = time.perf_counter()
    bad_epochs = 0

    for ep in range(tcfg.epochs):
        model.train()
        run, seen = 0.0, 0
        for sl in _batches(len(train_t), tcfg.batch_size, rng):
            x, y = _prepare(ws, train_t[sl], tcfg.shuffle_context, ctx_rng, mcfg.kind)
            opt.zero_grad()
            loss = loss_fn(model(x), y)
            loss.backward()
            opt.step()
            run += float(loss.detach()) * len(sl)
            seen += len(sl)
        tr_loss = run / max(1, seen)

        _, val_loss, _ = score_split(model, ws, "val", tcfg, mcfg.kind)
        history.append({"epoch": ep, "train_loss": tr_loss, "val_loss": val_loss})

        if val_loss < best["val_loss"] - 1e-9:
            best = {
                "val_loss": val_loss,
                "epoch": ep,
                "state": {k: v.detach().clone() for k, v in model.state_dict().items()},
            }
            bad_epochs = 0
        else:
            bad_epochs += 1
            if bad_epochs >= tcfg.early_stop_patience:
                break

    train_seconds = time.perf_counter() - t_start
    if best["state"] is not None:
        model.load_state_dict(best["state"])

    # score val and test with the SELECTED checkpoint. `shuffle_eval_only` keeps
    # training and checkpoint selection in normal order and destroys order ONLY
    # at scoring time — the direct test of whether the trained model uses order.
    eval_cfg = tcfg
    if tcfg.shuffle_eval_only and not tcfg.shuffle_context:
        eval_cfg = replace(tcfg, shuffle_context=True)
    val_scores, val_loss, _ = score_split(model, ws, "val", eval_cfg, mcfg.kind)
    t0 = time.perf_counter()
    test_scores, test_loss, timing = score_split(model, ws, "test", eval_cfg, mcfg.kind)
    infer_seconds = time.perf_counter() - t0

    return {
        "model": mcfg.to_dict(),
        "train": tcfg.to_dict(),
        "history": history,
        "selected_epoch": best["epoch"],
        "selection_criterion": "validation loss (label-free)",
        "val_scores": val_scores,
        "test_scores": test_scores,
        "val_loss": val_loss,
        "test_loss": test_loss,
        "efficiency": {
            "trainable_parameters": count_parameters(model),
            "model_size_bytes": model_size_bytes(model),
            "train_seconds": round(train_seconds, 2),
            "epochs_run": len(history),
            "train_windows": int(len(train_t)),
            "inference_seconds_test": round(infer_seconds, 3),
            "windows_per_second_test": round(len(test_scores) / max(1e-9, infer_seconds), 1),
            "peak_rss_mb": round(_peak_rss_mb(), 1),
            "torch_threads": torch.get_num_threads(),
            **timing,
        },
    }
