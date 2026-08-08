#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 3 — the attribute-reconstruction GCN.

RESEARCH ONLY (torch). Deliberately the SAME model the Phase-2 spike found best
(attribute-only reconstruction, `alpha=1.0`); Phase 3 is not looking for a
stronger GNN, it is asking whether the graph carries information.

    encode:  H = relu(A X W1);  Z = A H W2
    decode:  X_hat = A relu(Z) W3
    score:   per-node ||x - x_hat||

`A` is the ONLY thing that changes between arms:

  G0  no adjacency at all (plain Linear stack — a different code path)
  G1  A = I                      capacity control
  G2  A = the real graph         the measurement
  G3  A = random rewire          does connectivity alone help?
  G4  A = degree-preserving      is it degree rather than semantics?
  G5  A = relation family removed
  G7  A = real graph, anomaly_score withheld from X

G0 and G1 are mathematically equivalent (A=I makes the propagation a no-op);
running both is a deliberate consistency check that the graph code path adds
nothing by itself. Their parameter counts are identical by construction, which
is what makes "G2 vs G1" a clean topology comparison rather than a capacity one.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from scipy.stats import rankdata


@dataclass
class GCNConfig:
    n_features: int
    hidden: int = 64
    latent: int = 32
    dropout: float = 0.0
    use_graph: bool = True     # False -> G0, the plain-MLP code path

    def to_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class GCNTrainConfig:
    epochs: int = 300
    lr: float = 5e-3
    weight_decay: float = 0.0
    seed: int = 42

    def to_dict(self) -> dict:
        return dict(self.__dict__)


class _Prop(nn.Module):
    """Linear then optional sparse propagation. A=None => plain MLP layer."""

    def __init__(self, d_in: int, d_out: int):
        super().__init__()
        self.lin = nn.Linear(d_in, d_out)

    def forward(self, A, H):
        H = self.lin(H)
        return H if A is None else torch.sparse.mm(A, H)


class AttributeGCN(nn.Module):
    def __init__(self, cfg: GCNConfig):
        super().__init__()
        self.enc1 = _Prop(cfg.n_features, cfg.hidden)
        self.enc2 = _Prop(cfg.hidden, cfg.latent)
        self.dec = _Prop(cfg.latent, cfg.n_features)
        self.dropout = cfg.dropout

    def forward(self, A, X):
        h = F.relu(self.enc1(A, X))
        if self.dropout:
            h = F.dropout(h, p=self.dropout, training=self.training)
        z = self.enc2(A, h)
        return self.dec(A, F.relu(z))


def count_parameters(model: nn.Module) -> int:
    return int(sum(p.numel() for p in model.parameters() if p.requires_grad))


def model_size_bytes(model: nn.Module) -> int:
    return int(sum(p.numel() * p.element_size() for p in model.parameters()))


def _peak_rss_mb() -> float:
    try:
        import platform
        import resource

        v = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return v / (1024 * 1024) if platform.system() == "Darwin" else v / 1024
    except Exception:
        return float("nan")


def pct(x: np.ndarray) -> np.ndarray:
    """Percentile-rank calibration to [0,1] — matches PRAHARÍ's fused_score."""
    return rankdata(x, method="average") / len(x)


def train_and_score(
    X: np.ndarray,
    A,
    cfg: GCNConfig,
    tcfg: GCNTrainConfig,
    *,
    score_rows: np.ndarray | None = None,
) -> dict:
    """Fit the autoencoder and return per-node reconstruction error.

    Fully unsupervised: no labels, no train/test split of the graph (the whole
    point is transductive fusion, exactly as PRAHARÍ's PageRank fusion is
    computed over the whole event graph). `score_rows` selects which node rows
    are returned, so entity nodes in a bipartite graph are excluded from scoring.
    """
    torch.manual_seed(tcfg.seed)
    np.random.seed(tcfg.seed)
    torch.use_deterministic_algorithms(True, warn_only=True)

    mu, sd = X.mean(axis=0), X.std(axis=0)
    sd[sd < 1e-12] = 1.0
    Xt = torch.tensor((X - mu) / sd, dtype=torch.float32)

    model = AttributeGCN(cfg)
    opt = torch.optim.Adam(model.parameters(), lr=tcfg.lr, weight_decay=tcfg.weight_decay)

    t0 = time.perf_counter()
    model.train()
    losses = []
    for _ in range(tcfg.epochs):
        opt.zero_grad()
        loss = F.mse_loss(model(A, Xt), Xt)
        loss.backward()
        opt.step()
        losses.append(float(loss.detach()))
    train_seconds = time.perf_counter() - t0

    model.eval()
    t1 = time.perf_counter()
    with torch.no_grad():
        err = torch.linalg.norm(model(A, Xt) - Xt, dim=1).numpy()
    infer_seconds = time.perf_counter() - t1

    if score_rows is not None:
        err = err[score_rows]

    return {
        "error": err,
        "score": pct(err),
        "final_loss": losses[-1] if losses else float("nan"),
        "efficiency": {
            "trainable_parameters": count_parameters(model),
            "model_size_bytes": model_size_bytes(model),
            "train_seconds": round(train_seconds, 3),
            "inference_seconds": round(infer_seconds, 4),
            "nodes_per_second": round(len(err) / max(1e-9, infer_seconds), 1),
            "peak_rss_mb": round(_peak_rss_mb(), 1),
            "epochs": tcfg.epochs,
        },
    }
