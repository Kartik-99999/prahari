#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 2 — compact temporal representation models.

RESEARCH ONLY. This module imports torch and is NOT part of the PRAHARÍ
runtime; nothing in `services/` may import it. Install with:

    pip install -e '.[research]'

The ladder, in the order the blueprint requires (simplest first):

  A2a  MLPAutoencoder    row t -> row t          NO temporal context at all.
                         The mandated control: does a trainable nonlinear
                         representation alone explain any gain?
  A2a' MLPLag1           row t-1 -> row t        One step of context, no
                         recurrence. Separates "any temporal information" from
                         "a sequence model".
  A2b  GRUPredictor      rows [t-L, t-1] -> t
  A2c  LSTMPredictor     rows [t-L, t-1] -> t
  A2d  TinyTransformer   rows [t-L, t-1] -> t    2 layers, 4 heads, d_model 64.

Every model solves the SAME self-supervised task — predict (or reconstruct) the
feature vector of row t — and every model's anomaly score is the per-row
squared error of that prediction. No model ever sees a label.

Capacity is deliberately matched to roughly the same order of magnitude
(~30-60k trainable parameters) so an architecture comparison is not secretly a
capacity comparison. Parameter counts are reported with every result.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

import torch
import torch.nn as nn


@dataclass
class ModelConfig:
    name: str
    kind: str                 # mlp_ae | mlp_lag1 | gru | lstm | transformer
    n_features: int
    context_length: int       # 0 for mlp_ae, 1 for mlp_lag1, L for sequence models
    hidden: int = 64
    latent: int = 32
    layers: int = 1
    heads: int = 4
    ff_mult: int = 2
    dropout: float = 0.0

    def to_dict(self) -> dict:
        return dict(self.__dict__)


class MLPAutoencoder(nn.Module):
    """A2a — the non-temporal control. Sees ONLY row t.

    A bottleneck autoencoder: without the bottleneck it would learn the
    identity and produce a meaningless (zero) anomaly score.
    """

    def __init__(self, cfg: ModelConfig):
        super().__init__()
        f, h, z = cfg.n_features, cfg.hidden, cfg.latent
        self.encoder = nn.Sequential(
            nn.Linear(f, h), nn.ReLU(), nn.Linear(h, z), nn.ReLU()
        )
        self.decoder = nn.Sequential(nn.Linear(z, h), nn.ReLU(), nn.Linear(h, f))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        # x: (B, F)
        return self.decoder(self.encoder(x))


class MLPLag1(nn.Module):
    """A2a' — one lag of context, no recurrence and no sequence."""

    def __init__(self, cfg: ModelConfig):
        super().__init__()
        f, h = cfg.n_features, cfg.hidden
        self.net = nn.Sequential(
            nn.Linear(f, h), nn.ReLU(), nn.Linear(h, h), nn.ReLU(), nn.Linear(h, f)
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        # x: (B, 1, F) -> use the single context step
        return self.net(x[:, -1, :])


class _RNNPredictor(nn.Module):
    def __init__(self, cfg: ModelConfig, cell: type[nn.Module]):
        super().__init__()
        self.rnn = cell(
            input_size=cfg.n_features,
            hidden_size=cfg.hidden,
            num_layers=cfg.layers,
            batch_first=True,
            dropout=cfg.dropout if cfg.layers > 1 else 0.0,
        )
        self.head = nn.Linear(cfg.hidden, cfg.n_features)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        # x: (B, L, F) -> predict row t from the final hidden state
        out, _ = self.rnn(x)
        return self.head(out[:, -1, :])


class GRUPredictor(_RNNPredictor):
    """A2b."""

    def __init__(self, cfg: ModelConfig):
        super().__init__(cfg, nn.GRU)


class LSTMPredictor(_RNNPredictor):
    """A2c."""

    def __init__(self, cfg: ModelConfig):
        super().__init__(cfg, nn.LSTM)


class _SinusoidalPositions(nn.Module):
    """Fixed sinusoidal positional encoding — no learned position table, so
    sequence-length ablations do not change the parameter count."""

    def __init__(self, d_model: int, max_len: int = 4096):
        super().__init__()
        pe = torch.zeros(max_len, d_model)
        pos = torch.arange(max_len, dtype=torch.float32).unsqueeze(1)
        div = torch.exp(
            torch.arange(0, d_model, 2, dtype=torch.float32)
            * (-math.log(10000.0) / d_model)
        )
        pe[:, 0::2] = torch.sin(pos * div)
        pe[:, 1::2] = torch.cos(pos * div[: pe[:, 1::2].shape[1]])
        self.register_buffer("pe", pe, persistent=False)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return x + self.pe[: x.shape[1]].unsqueeze(0)


class TinyTransformer(nn.Module):
    """A2d — a deliberately SMALL encoder. Deployment discipline is part of the
    research question: a model that wins on ROC but cannot run on end-of-life
    government hardware has not earned its complexity."""

    def __init__(self, cfg: ModelConfig):
        super().__init__()
        d = cfg.hidden
        self.proj = nn.Linear(cfg.n_features, d)
        self.pos = _SinusoidalPositions(d)
        layer = nn.TransformerEncoderLayer(
            d_model=d,
            nhead=cfg.heads,
            dim_feedforward=d * cfg.ff_mult,
            dropout=cfg.dropout,
            batch_first=True,
            norm_first=True,
        )
        self.encoder = nn.TransformerEncoder(layer, num_layers=cfg.layers)
        self.head = nn.Linear(d, cfg.n_features)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        # x: (B, L, F). Causal masking is unnecessary: the target row t is never
        # inside the context window, so no position can attend to the answer.
        h = self.pos(self.proj(x))
        h = self.encoder(h)
        return self.head(h[:, -1, :])


BUILDERS = {
    "mlp_ae": MLPAutoencoder,
    "mlp_lag1": MLPLag1,
    "gru": GRUPredictor,
    "lstm": LSTMPredictor,
    "transformer": TinyTransformer,
}


def build_model(cfg: ModelConfig) -> nn.Module:
    if cfg.kind not in BUILDERS:
        raise KeyError(f"unknown model kind {cfg.kind!r}; have {sorted(BUILDERS)}")
    return BUILDERS[cfg.kind](cfg)


def count_parameters(model: nn.Module) -> int:
    return int(sum(p.numel() for p in model.parameters() if p.requires_grad))


def model_size_bytes(model: nn.Module) -> int:
    return int(
        sum(p.numel() * p.element_size() for p in model.parameters())
        + sum(b.numel() * b.element_size() for b in model.buffers())
    )


#: The Phase-2 ladder. `hidden` values are chosen so parameter counts land in
#: the same order of magnitude — see the efficiency table in the phase doc.
def ladder(n_features: int, context_length: int) -> list[ModelConfig]:
    return [
        ModelConfig("A2a_mlp_ae", "mlp_ae", n_features, 0, hidden=128, latent=32),
        ModelConfig("A2a_mlp_lag1", "mlp_lag1", n_features, 1, hidden=96),
        ModelConfig("A2b_gru", "gru", n_features, context_length, hidden=64),
        ModelConfig("A2c_lstm", "lstm", n_features, context_length, hidden=56),
        ModelConfig(
            "A2d_transformer", "transformer", n_features, context_length,
            hidden=64, layers=2, heads=4, ff_mult=2,
        ),
    ]
