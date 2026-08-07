#!/usr/bin/env python3
"""Deep graph anomaly detection over the PRAHARI event-similarity graph.

A DOMINANT-style attributed graph autoencoder (Ding et al., 2019, "Deep Anomaly
Detection on Attributed Networks"): a shared GCN encoder feeds two decoders —
one reconstructing node ATTRIBUTES, one reconstructing STRUCTURE. Anomalous
nodes are those the model reconstructs badly, because the model has learned the
manifold of *normal* behaviour-in-context.

Why this shape fits PRAHARI:
  * It is UNSUPERVISED — no labels anywhere, same discipline as the pyOD layer.
  * It consumes exactly the existing behavioural features as node attributes and
    the existing IDF x decay similarity graph as structure, so it slots in where
    `run_fusion` sits without touching anything upstream or downstream.
  * PageRank-lift fusion diffuses ONE SCALAR (anomaly_score) over structure.
    A GCN diffuses the WHOLE FEATURE VECTOR, so it can learn that a particular
    combination of behaviours is unusual *for that neighbourhood* — which is
    what a low-and-slow insider looks like.

Determinism: single seed, fixed generator for negative sampling, CPU only.
No pretrained weights, no downloads — air-gap safe.
"""

from __future__ import annotations

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from scipy.stats import rankdata

DEFAULT_SEED = 42


def set_seed(seed: int = DEFAULT_SEED) -> None:
    torch.manual_seed(seed)
    np.random.seed(seed)
    torch.use_deterministic_algorithms(True, warn_only=True)


def normalized_adjacency(graph, event_ids: list[str]) -> torch.Tensor:
    """Symmetric-normalized sparse adjacency with self-loops: D^-1/2 (A+I) D^-1/2.

    Uses the similarity graph's IDF x temporal-decay weights, so the GCN
    propagates along exactly the same edges the frozen fusion does.
    """
    idx = {e: i for i, e in enumerate(event_ids)}
    n = len(event_ids)
    rows, cols, vals = [], [], []
    for u, v, d in graph.edges(data=True):
        w = float(d.get("weight", 1.0))
        iu, iv = idx[u], idx[v]
        rows += [iu, iv]
        cols += [iv, iu]
        vals += [w, w]
    # self-loops
    rows += list(range(n))
    cols += list(range(n))
    vals += [1.0] * n

    i = torch.tensor([rows, cols], dtype=torch.long)
    v = torch.tensor(vals, dtype=torch.float32)
    A = torch.sparse_coo_tensor(i, v, (n, n)).coalesce()

    deg = torch.sparse.sum(A, dim=1).to_dense()
    dinv = torch.pow(deg.clamp(min=1e-12), -0.5)
    ii = A.indices()
    vv = A.values() * dinv[ii[0]] * dinv[ii[1]]
    return torch.sparse_coo_tensor(ii, vv, (n, n)).coalesce()


def edge_index_from_graph(graph, event_ids: list[str]) -> torch.Tensor:
    """Positive (existing) edges as a 2xE long tensor, one direction each."""
    idx = {e: i for i, e in enumerate(event_ids)}
    rows, cols = [], []
    for u, v in graph.edges():
        rows.append(idx[u])
        cols.append(idx[v])
    return torch.tensor([rows, cols], dtype=torch.long)


class GCNLayer(nn.Module):
    def __init__(self, d_in: int, d_out: int):
        super().__init__()
        self.lin = nn.Linear(d_in, d_out)

    def forward(self, A: torch.Tensor, H: torch.Tensor) -> torch.Tensor:
        return torch.sparse.mm(A, self.lin(H))


class Dominant(nn.Module):
    """Shared GCN encoder + attribute decoder + structure (inner-product) decoder."""

    def __init__(self, d_in: int, d_hidden: int = 64, d_emb: int = 32, dropout: float = 0.0):
        super().__init__()
        self.enc1 = GCNLayer(d_in, d_hidden)
        self.enc2 = GCNLayer(d_hidden, d_emb)
        self.attr_dec = GCNLayer(d_emb, d_in)
        self.dropout = dropout

    def encode(self, A: torch.Tensor, X: torch.Tensor) -> torch.Tensor:
        h = F.relu(self.enc1(A, X))
        if self.dropout:
            h = F.dropout(h, p=self.dropout, training=self.training)
        return self.enc2(A, h)

    def forward(self, A: torch.Tensor, X: torch.Tensor):
        Z = self.encode(A, X)
        X_hat = self.attr_dec(A, F.relu(Z))
        return Z, X_hat


def _structure_loss(
    Z: torch.Tensor,
    pos: torch.Tensor,
    n_nodes: int,
    gen: torch.Generator,
    neg_ratio: int = 1,
):
    """Inner-product structure reconstruction with negative sampling.

    Full N x N reconstruction is O(N^2) memory (45M entries at N=6.7k); negative
    sampling is the standard GAE treatment and keeps this CPU-friendly.
    Returns (loss, per-node structure error).
    """
    n_pos = pos.shape[1]
    neg_src = torch.randint(0, n_nodes, (n_pos * neg_ratio,), generator=gen)
    neg_dst = torch.randint(0, n_nodes, (n_pos * neg_ratio,), generator=gen)

    pos_logit = (Z[pos[0]] * Z[pos[1]]).sum(dim=1)
    neg_logit = (Z[neg_src] * Z[neg_dst]).sum(dim=1)

    loss = F.binary_cross_entropy_with_logits(
        pos_logit, torch.ones_like(pos_logit)
    ) + F.binary_cross_entropy_with_logits(neg_logit, torch.zeros_like(neg_logit))

    # per-node structure error: how badly this node's own edges are reconstructed
    with torch.no_grad():
        err = torch.zeros(n_nodes)
        cnt = torch.zeros(n_nodes)
        pe = F.binary_cross_entropy_with_logits(
            pos_logit, torch.ones_like(pos_logit), reduction="none"
        )
        for side in (0, 1):
            err.index_add_(0, pos[side], pe)
            cnt.index_add_(0, pos[side], torch.ones_like(pe))
        ne = F.binary_cross_entropy_with_logits(
            neg_logit, torch.zeros_like(neg_logit), reduction="none"
        )
        err.index_add_(0, neg_src, ne)
        err.index_add_(0, neg_dst, ne)
        cnt.index_add_(0, neg_src, torch.ones_like(ne))
        cnt.index_add_(0, neg_dst, torch.ones_like(ne))
        struct_err = err / cnt.clamp(min=1.0)
    return loss, struct_err


def train_dominant(
    X: np.ndarray,
    graph,
    event_ids: list[str],
    *,
    alpha: float = 0.7,
    epochs: int = 300,
    lr: float = 5e-3,
    d_hidden: int = 64,
    d_emb: int = 32,
    weight_decay: float = 0.0,
    seed: int = DEFAULT_SEED,
    verbose: bool = False,
) -> dict:
    """Fit the autoencoder and return per-node reconstruction errors.

    alpha weights attribute vs structure reconstruction in the training loss and
    in the final node score (alpha=1 -> attributes only).
    """
    set_seed(seed)
    gen = torch.Generator().manual_seed(seed)

    # standardize features (same treatment the pyOD layer gives them)
    mu, sd = X.mean(axis=0), X.std(axis=0)
    sd[sd < 1e-12] = 1.0
    Xs = torch.tensor((X - mu) / sd, dtype=torch.float32)

    A = normalized_adjacency(graph, event_ids)
    pos = edge_index_from_graph(graph, event_ids)
    n = len(event_ids)

    model = Dominant(Xs.shape[1], d_hidden=d_hidden, d_emb=d_emb)
    opt = torch.optim.Adam(model.parameters(), lr=lr, weight_decay=weight_decay)

    model.train()
    for ep in range(epochs):
        opt.zero_grad()
        Z, X_hat = model(A, Xs)
        attr_loss = F.mse_loss(X_hat, Xs)
        struct_loss, _ = _structure_loss(Z, pos, n, gen)
        loss = alpha * attr_loss + (1 - alpha) * struct_loss
        loss.backward()
        opt.step()
        if verbose and (ep % 50 == 0 or ep == epochs - 1):
            print(
                f"    epoch {ep:>4}  loss={loss.item():.5f} "
                f"attr={attr_loss.item():.5f} struct={struct_loss.item():.5f}"
            )

    model.eval()
    with torch.no_grad():
        Z, X_hat = model(A, Xs)
        attr_err = torch.linalg.norm(X_hat - Xs, dim=1)
        _, struct_err = _structure_loss(Z, pos, n, gen)

    return {
        "attr_err": attr_err.numpy(),
        "struct_err": struct_err.numpy(),
        "embedding": Z.numpy(),
        "alpha": alpha,
    }


def pct(x: np.ndarray) -> np.ndarray:
    """Percentile-rank calibration to [0,1] — same treatment as fused_score."""
    return rankdata(x, method="average") / len(x)


def dominant_score(res: dict, alpha: float | None = None) -> np.ndarray:
    """Combine the two reconstruction errors into one calibrated node score."""
    a = res["alpha"] if alpha is None else alpha
    return pct(a * pct(res["attr_err"]) + (1 - a) * pct(res["struct_err"]))
