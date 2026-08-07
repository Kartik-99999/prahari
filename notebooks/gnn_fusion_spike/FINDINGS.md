# Research spike — deep graph learning for PRAHARÍ fusion

**Status:** research spike. **No changes to `services/`.** Nothing shipped, nothing claimed in `RESULTS.md`.
**Date:** 2026-08-07 · **Branch:** `worktree-gnn-fusion-spike`

## Question

The correlation stage (`services/graph/fuse.py`) fuses weak signals with
**anomaly lift** — `personalized_PageRank / uniform_PageRank` over the
event-similarity graph, seeded by the UEBA `anomaly_score`.

That diffuses **one scalar** over structure. A graph neural network diffuses the
**whole feature vector**, so it can learn that a *combination* of behaviours is
unusual *for a given neighbourhood*. Does that close a measured gap?

The target gap is the project's own: ML-4 lifted insider fusion recall to
**31/45 (69%)** and left the residual open.

## Method

A **DOMINANT**-style attributed graph autoencoder (Ding et al., 2019): a 2-layer
GCN encoder with two decoders — one reconstructing node **attributes**, one
reconstructing **structure** (inner-product, negative-sampled). Anomaly =
reconstruction error. Unsupervised; no labels anywhere.

Everything except the fusion function is **frozen and identical across arms**:

- node attributes = the exact production model-input columns, re-checked with `assert_no_leakage`
- graph = the production `build_similarity_graph` (IDF × temporal decay, auto insider/external mode)
- downstream = the production `incidents.assemble` (TAU=0.90, merge rules, incident scoring)
- `_has_lateral` uses the event-derived check `scenario2_eval.py` already uses (no Neo4j), applied to every arm

Any delta is therefore attributable to the fusion method alone.

**Baseline reproduction gate (passed).** Before comparing anything, the frozen
PageRank arm was re-run and matched the published numbers exactly:
scenario-1 **13/13, precision 0.217**; scenario-2 **31/45**; insider mode
auto-detected on scenario-2 (anchor fraction 0.000).

All numbers below are the **mean of 5 seeds** (42, 1, 7, 13, 2024), blended with
the frozen baseline at `w=0.5`. `alpha` weights attribute vs structure
reconstruction (`alpha=1.0` = attributes only).

## Headline result — `gcn alpha=1.0`, hybrid w=0.5, 5 seeds

| Scenario | Top-incident recall | ROC (fused) | Precision | Top incident size |
|---|---|---|---|---|
| **s1** APT (controlled) | 13/13 → **13/13** (SD 0.00) | 0.951 → **0.985** | 0.217 → 0.178 | 60 → 73 |
| **s2** insider (held-out) | 31/45 → **45.0/45** (SD 0.00) | 0.915 → **0.970** | 0.215 → 0.158 | 144 → 285 |
| **OT** Modbus/SCADA (held-out) | 4/30 → **22.2/30** (SD 0.40) | 0.803 → **0.942** | 0.800 → 0.526 | 5 → 42 |

**The insider gap closes completely: 31/45 → 45/45**, every seed, the whole
campaign in one incident. That is the residual ML-4 left open.

The s2 result is **not** an artifact of blending or of feeding the model the
UEBA score. Verified separately (3 seeds):

| s2 variant | recall | ROC |
|---|---|---|
| pure GNN (`w=1.0`), features **+ heat** | 45/45 | 0.995 |
| pure GNN (`w=1.0`), **features only** | 45/45 | 0.995 |
| hybrid (`w=0.5`), features only | 45/45 | 0.969 |

It holds with no baseline blend and with `anomaly_score` withheld entirely.

## The ablation that matters — does the *graph* earn its place?

`mlp a=1.0` replaces the adjacency with the identity matrix: same model, same
features, **no graph anywhere**. It is the control that decides whether "graph"
in graph-neural-network is doing real work.

| Scenario | baseline | gcn a=0.7 | gcn a=1.0 | **mlp a=1.0 (no graph)** |
|---|---|---|---|---|
| s1 recall | 13/13 | 13.0/13 | **13.0/13** | **11.0/13** ← regresses |
| s2 recall | 31/45 | 33.8/45 | **45.0/45** | 44.8/45 (prec **0.253**) |
| OT recall | 4/30 | **24.0/30** | 22.2/30 | **19.0/30** (ROC 0.849 vs 0.942) |

Read honestly:

- **The graph is load-bearing on s1 and OT.** Removing it costs 2 of 13 malicious
  events on the APT and drops OT recall 22.2 → 19.0 with ROC 0.942 → 0.849.
- **The graph is not needed on s2.** A plain deep autoencoder gets 44.8/45 —
  and at **precision 0.253, better than the baseline's 0.215**, in a 178-event
  incident rather than 285. For scenario-2 alone, the graph-free model is the
  better engineering choice.
- **The structure decoder is mostly a liability.** Full DOMINANT (`alpha=0.7`)
  is worse than attribute-only on s1 and much worse on s2 (33.8 vs 45.0). It
  wins only on OT recall (24.0 vs 22.2, at worse precision: 0.434 vs 0.526).

So the win comes primarily from **deep attribute reconstruction**, with the
graph convolution adding a real but smaller contribution on 2 of 3 scenarios.

## Why the OT baseline fails — and why the cheap fix doesn't work

Not fragmentation. The 30 malicious OT events are well connected (degree 23–81,
**zero isolated**). The failure is **ranking**: only **4/30** clear TAU under
baseline vs **25/30** under the GNN.

Mechanism: OT malicious events have median `anomaly_score` 0.820 (7/30 above
0.90) and live in a **busy** PLC neighbourhood. Anomaly *lift* divides by uniform
PageRank precisely to cancel benign-hub bias — and on OT that cancels the
attack's own heat.

**The dependency-free fix was tested and rejected.** Softening the denominator
to `personalized_PR / uniform_PR^beta`:

| beta | OT | s2 | s1 |
|---|---|---|---|
| **1.0** (current) | 4/30 | **31/45** | **13/13** |
| 0.5 | 8/30 | 20/45 | 12/13 |
| 0.0 | 12/30 | 27/45 | 10/13 |

OT's best (`beta=0`) reaches only 12/30 — half the GNN's — and regresses both
other scenarios. No single `beta` serves all three; the hub correction is
load-bearing on IT and harmful on OT, and a scalar exponent cannot express that.
This is an attempt to reproduce the win *without* deep learning that **failed**.

## The cost, stated plainly

Precision drops in **every** scenario. In analyst terms — false positives inside
the top incident:

| | baseline | gcn a=1.0 |
|---|---|---|
| s1 | 47 FP (13 real) | 60 FP (13 real) |
| s2 | 113 FP (31 real) | 240 FP (45 real) |
| OT | 1 FP (4 real) | 20 FP (22 real) |

s2 buys **+14 malicious events for +127 false positives**; OT buys **+18 for
+19**. Both are defensible for a campaign-level incident an analyst opens once —
but this is a real cost and must ship stated, not hidden behind the recall number.

| | |
|---|---|
| Training (CPU, no GPU) | 2.8 s (OT) · 7.2 s (s1) · 26.7 s (s2, 6.8k nodes / 393k edges) |
| Determinism | verified — identical scores on repeat runs at a fixed seed |
| New dependency | **torch 2.13** (~200 MB) — the one real cost |
| Air-gap | safe: no pretrained weights, no downloads, CPU-only |

## Caveats

1. **Three synthetic scenarios.** No public-benchmark number here: CIC-IDS-2017
   evaluates *point detection*, and this spike changes *fusion*, which that
   benchmark does not exercise. The defensible public number is unchanged.
2. **Hyperparameters are first-choice defaults** (`epochs=300, hidden=64,
   emb=32, lr=5e-3`), not tuned. `w=0.5` was chosen a priori; the `w` and
   `alpha` sweeps are sensitivity analysis, not selection.
3. **`alpha` and `w` are scenario-sensitive** — `alpha=0.7`/`w=0.75` favour OT,
   `alpha=1.0`/`w=0.5` favour s1+s2. A shipped version must pick one frozen
   setting and report the cost on the others, exactly as ML-1..ML-4 did.
4. The **torch dependency** conflicts with the zero-egress, end-of-life-hardware
   story that is this project's differentiator.

## Recommendation

1. **Ship `gcn alpha=1.0` as an opt-in fusion path** (`PRAHARI_GNN_FUSION=1`,
   default OFF), measured before/after exactly like ML-1..ML-4, reported **with
   the precision cost**. It closes the project's own biggest published gap
   (31/45 → 45/45) and holds 13/13 on the APT.
2. **Port the model to numpy before adopting torch.** It is a 2-layer GCN
   autoencoder — ~100 lines with hand-derived gradients, verifiable against this
   implementation by finite-difference gradient check. That preserves the
   air-gap story, which is worth more here than autograd convenience.
3. **Drop the structure decoder** (`alpha=1.0`) unless OT is the priority; it
   costs more than it returns on 2 of 3 scenarios.
4. Do **not** claim "GNN improves fusion" generally. The honest claim is:
   *deep attribute reconstruction over the provenance graph closes the insider
   correlation gap and fixes OT correlation, at a measured precision cost, with
   the graph contributing on 2 of 3 scenarios.*

## Reproduce

```bash
cd notebooks/gnn_fusion_spike
python check_baseline.py s2      # baseline reproduction gate
python run_spike.py    s2        # arms on one scenario
python stability.py    ot        # seed stability + w sweep
python ablation.py     s2        # graph ablation (gcn vs mlp)
```

Requires `torch` in the venv and the gitignored `data/` artifacts from the
primary checkout (`PRAHARI_DATA_ROOT` overrides the location).
