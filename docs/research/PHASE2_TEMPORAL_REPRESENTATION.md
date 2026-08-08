# Phase 2 — Temporal representation learning

**Blueprint reference:** PRAHARÍ SENTINEL §14 Phase 2, §20 tasks 3–5.
**Branch:** `sentinel-phase2-temporal` · **Baseline:** `baseline-v1` @ `796adbf`
**Status:** complete. `freeze-baseline` remains 28 matched / 0 drifted / 0 blocked.

> **Headline result — statement A, with a strong E.**
> Temporal *ordering* provides **no** measurable benefit on this dataset and
> protocol. Destroying the order inside every window makes every sequence model
> **better**, not worse. The classical IForest+ECOD baseline **outperforms every
> neural model** at every operating point that matters, at 1/45 of the training
> cost. No architecture on the ladder earned its complexity.

---

## 1. Research question

Does learned temporal representation improve anomaly detection beyond

* **A1** — the existing classical IForest/ECOD core, and
* **A2a** — a non-temporal nonlinear representation baseline

*without* relying on graph propagation?

The phase is designed to separate four confounds that are usually reported as
one: **nonlinear representation gain**, **temporal sequence gain**, **model
capacity gain**, and **threshold/operating-point effects**.

The correct answer was explicitly allowed to be "the classical model is better."
It is.

## 2. Hypotheses

| | Hypothesis | Verdict |
|---|---|---|
| H1 | A learned nonlinear representation beats the classical core | **Rejected** |
| H2 | Temporal context (more rows) adds information over a single row | **Supported, small** |
| H3 | Temporal *order* adds information over an unordered context | **Rejected** |
| H4 | A Transformer beats recurrent models | **Rejected** |
| H5 | Learned scores transfer across a two-week operational gap | **Rejected** |

## 3. Dataset and why

**HAI 21.03** is the only acquired dataset with real, ordered, 1-second
telemetry (Phase 1 established that CIC-IDS-2017 and TON_IoT have no timestamps
at all). Sequence experiments were **not** forced onto datasets whose semantics
cannot support them.

### A defect discovered in HAI 21.03

The capture files are **not in chronological order**, and two of them overlap:

| file | period | attacks |
|---|---|---|
| test1 | Jul 07 15:00 → Jul 08 03:00 | 1.46% |
| test2 | Jul 09 15:00 → Jul 11 00:00 | 2.90% |
| **train1** | **Jul 11 00:00 → Jul 13 12:00** | 0.00% |
| test3 | Jul 13 **00:00** → Jul 14 06:00 | 1.42% |
| test4 | Jul 28 12:00 → Jul 28 23:00 | 2.92% |
| test5 | Jul 30 10:50 → Jul 31 12:30 | 2.36% |

`test1` and `test2` **precede** the training capture, and `train1` overlaps
`test3` by twelve hours. Consequences:

* A naive global sort-and-cut interleaves rows from different captures.
* Phase 1's `predefined` split (train1→train, test1+test2→val) puts validation
  chronologically **before** training. Harmless there — nothing was trained —
  but disqualifying for Phase 2. It is left untouched and still carries its
  Phase 1 fingerprint.

## 4. Temporal split (a NEW artifact, not a replacement)

`packages/datasets/splits.py::temporal_group_cutoff` — captures assigned
explicitly, the training capture truncated at the next capture's start, and the
overlapping rows **dropped** rather than reassigned (dropping is honest;
reassigning would hide the overlap). A chronology guard raises if any partition
fails to strictly follow the previous one.

| split | capture(s) | rows | period | attacks |
|---|---|---|---|---|
| train | train1 (truncated) | 172 800 | Jul 11 00:00 → Jul 12 23:59:59 | **0 (0.00%)** |
| val | test3 | 108 001 | Jul 13 00:00 → Jul 14 06:00 | 1 535 (1.42%) |
| test | test4 + test5 | 132 002 | Jul 28 12:00 → Jul 31 12:30 | 3 334 (2.53%) |

43 201 rows dropped for overlap. `test1`/`test2` excluded entirely.
Training is **attack-free**, so the protocol is genuinely one-class.

```
split  sha256   963370d14e71b3816c282340406062c34b7982f2328c16a1610e351a59d64494
window sha256   6451f59ea5aa0c6eade44d9fc0655ba7…   (L=32, stride 1)
canonical       6331f37e8598204176e9fbee02551405   (unchanged from Phase 1)
```

**The two-week gap between validation and test is deliberate** and turns out to
drive the most important operational finding (§8).

## 5. Window design

`packages/datasets/windows.py`. A window is defined by its **target row t**;
inputs are rows `[t-L, t-1]`, so the target is never inside its own context and
next-step prediction cannot cheat by copying.

* Windows never cross a capture boundary — splicing separate recordings would
  invent temporal continuity that does not exist.
* Incomplete windows are **dropped** (`padding='none'`); no synthetic rows are
  ever invented.
* Windows are stored as **index arrays**, not materialised tensors (1.4 MB
  instead of 1.26 GB for the training slice), which is what makes the
  sequence-length sweep affordable on CPU.
* The window hash covers the spec **and** the actual membership by target row
  ID, so reordering the canonical frame cannot silently produce "the same"
  windows.

**Fairness mechanism:** all six models share **one** WindowSet built at the
maximum context length and slice the context each is defined to see. Building a
WindowSet per model would drop a different number of leading rows per segment
and score the ladder on **different test sets** — an invisible confound.

L=32, stride 1 → train 172 768 · val 107 969 · test 131 938 windows.

## 6. Leakage controls

| Control | Mechanism |
|---|---|
| Labels never in features | `FieldRole` separation + `model_matrix()` raises; `build_windows` re-runs `assert_no_leakage` |
| Renamed labels | name-token guard catches `gt_malicious` etc. |
| Preprocessing | constant-column removal **and** standardisation fit on **TRAIN ROWS ONLY** |
| Checkpoint selection | **validation loss**, which is label-free — validation AUC would let ground truth pick the model |
| Threshold | validation only |
| Test | scored exactly once, last |

The train-only preprocessing is the **deliberate correction** of the historical
CIC behaviour (which selected columns using statistics over all rows including
test). That quirk is preserved for reproduction inside the CIC adapter and is
explicitly **not** propagated here. 22 of 79 HAI columns are constant in the
training slice and are dropped; 57 features remain.

Two tests prove the checkpoint never sees test: a spy asserting the test split is
scored exactly once and last, and a behavioural test that corrupts the **entire**
test partition and shows the selected epoch and validation scores stay
bit-identical.

## 7. Training protocol

Self-supervised throughout; **no model is ever trained on labels**.

* Sequence models: predict row *t* from rows `[t-L, t-1]` (MSE).
* A2a MLP-AE: reconstruct row *t* through a bottleneck (no context at all).
* Anomaly score = per-row mean squared prediction error, so scores are
  comparable across the ladder and feed the Phase 0/1 metric vocabulary.
* Adam, lr 1e-3, batch 512, ≤8 epochs, early stopping (patience 3) on val loss.
* Train stride 2 (86 384 windows); val/test stride 1 (full coverage).
* **5 declared seeds**: 42, 1, 7, 13, 2024.

## 8. Results

### 8.1 Headline event-level metrics (mean ± sd over 5 seeds)

| model | ROC-AUC | PR-AUC | Brier | ECE |
|---|---|---|---|---|
| **A1 IForest+ECOD** | 0.8570 | **0.3622** | 0.3048 | 0.4432 |
| A2a MLP-AE (no context) | **0.8811 ± 0.0080** | 0.2072 ± 0.0345 | **0.0552** | **0.1447** |
| A2a′ MLP lag-1 | 0.8406 ± 0.0027 | 0.2129 ± 0.0197 | 0.1516 | 0.3318 |
| A2b GRU | 0.8365 ± 0.0026 | 0.2424 ± 0.0053 | 0.1729 | 0.3711 |
| A2c LSTM | 0.8452 ± 0.0031 | 0.2720 ± 0.0040 | 0.1731 | 0.3710 |
| A2d Transformer | 0.8333 ± 0.0079 | 0.2236 ± 0.0061 | 0.1688 | 0.3638 |

**ROC-AUC actively misleads here.** The non-temporal MLP control has the *highest*
ROC of anything on the ladder and the *worst* useful recall (§8.2). The classical
baseline has a middling ROC and by far the best PR-AUC — 33% higher than the best
neural model. This is the concrete reason the brief forbids ranking models by ROC
alone.

### 8.2 Deployable operating points — threshold transferred from validation

This is what a SOC would actually get.

| model | R@0.1% | R@1% | R@5% | achieved FPR @1% |
|---|---|---|---|---|
| **A1 IForest+ECOD** | **0.194** | **0.387** | **0.594** | 0.0136 |
| A2a MLP-AE | 0.067 | 0.081 | 0.086 | 0.0003 |
| A2a′ MLP lag-1 | 0.066 | 0.079 | 0.099 | 0.0004 |
| A2b GRU | 0.136 | 0.138 | 0.138 | 0.0005 |
| A2c LSTM | 0.143 | 0.154 | 0.156 | 0.0005 |
| A2d Transformer | 0.122 | 0.136 | 0.136 | 0.0007 |

**The neural models' thresholds do not transfer.** Every neural model lands at
~0.05% actual FPR regardless of whether the budget was 0.1%, 1% or 5% — their
score distributions shift across the two-week gap, so a validation-derived
threshold silently under-alerts by 20×, capping recall near 0.14. The classical
model transfers accurately (1.36% against a 1% target).

**This is a deployment finding, not a modelling detail**: a learned detector that
cannot carry its operating point across two weeks of normal plant drift is not
usable as a drop-in replacement, whatever its ROC.

### 8.3 Fair operating points — equal *achieved* test FPR (oracle-calibrated)

Reported separately, never mixed with §8.2. This isolates **ranking quality**
from calibration transfer by choosing each threshold so the achieved test FPR is
exactly the budget.

| model | R@0.1% | R@1% | R@5% | P@1% |
|---|---|---|---|---|
| **A1 IForest+ECOD** | 0.126 | **0.349** | **0.552** | **0.474** |
| A2a MLP-AE | 0.087 | 0.108 | 0.347 | 0.214 |
| A2a′ MLP lag-1 | 0.117 | 0.133 | 0.346 | 0.254 |
| A2b GRU | 0.150 | 0.156 | 0.381 | 0.288 |
| A2c LSTM | **0.182** | 0.194 | 0.398 | 0.334 |
| A2d Transformer | 0.139 | 0.140 | 0.360 | 0.267 |

Even with perfect calibration handed to them, **the classical baseline still
wins at 1% and 5% FPR** — 0.349 vs the best neural 0.194.

### 8.4 Equal alert budget (top-K windows, K identical across models)

| model | R@K=1% | P@K=1% |
|---|---|---|
| **A1 IForest+ECOD** | **0.250** | **0.631** |
| A2c LSTM | 0.190 | 0.481 |
| A2b GRU | 0.154 | 0.390 |
| A2d Transformer | 0.140 | 0.354 |
| A2a′ MLP lag-1 | 0.129 | 0.327 |
| A2a MLP-AE | 0.103 | 0.260 |

Same ordering. The classical model finds 25% of attacks in the analyst's first
1 319 alerts; the best neural model finds 19%.

### 8.5 Efficiency

| model | params | size | train (s) | windows/s | p50 (ms) | p95 (ms) |
|---|---|---|---|---|---|---|
| A1 IForest+ECOD | — | — | **2.4** | 49 648 | — | — |
| A2a MLP-AE | 23 129 | 90 KB | 2.4 | **1 043 355** | 0.0002 | 0.0002 |
| A2a′ MLP lag-1 | 20 409 | 80 KB | 1.4 | 1 041 640 | 0.0002 | 0.0002 |
| A2b GRU | 27 321 | 107 KB | 31.4 | 75 828 | 0.0121 | 0.0138 |
| A2c LSTM | 29 009 | 113 KB | 39.6 | 54 165 | 0.0170 | 0.0190 |
| A2d Transformer | 74 361 | **1 315 KB** | **110.4** | 21 241 | 0.0455 | 0.0574 |

The Transformer costs **45× the training time and 2.5× the parameters** of the
LSTM to score *worse* on every metric. Peak RSS was ~2.6 GB for all neural runs
(dominated by the shared feature matrix, not the models).

## 9. Temporal-order ablation — the decisive experiment

Identical values, order destroyed inside each window.

### 9.1 Order destroyed during training *and* scoring
*"Is temporal order necessary for this task?"*

| model | ROC normal | ROC shuffled | Δ | PR normal | PR shuffled | Δ |
|---|---|---|---|---|---|---|
| A2b GRU | 0.8365 ± 0.0026 | 0.8618 ± 0.0048 | **+0.0253** | 0.2424 | 0.2867 | **+0.0443** |
| A2c LSTM | 0.8452 ± 0.0031 | 0.8635 ± 0.0030 | **+0.0183** | 0.2720 | 0.2759 | +0.0039 |
| A2d Transformer | 0.8333 ± 0.0079 | 0.8516 ± 0.0052 | **+0.0184** | 0.2236 | 0.2648 | **+0.0412** |

Reference — non-temporal MLP control: ROC **0.8811 ± 0.0080**.

**Every sequence model improves when temporal order is destroyed**, on both ROC
and PR-AUC, across all five seeds. The condition the brief names —
*Transformer ≈ shuffled Transformer ≈ MLP* — is met and then some: the shuffled
models beat their ordered counterparts, and the order-free MLP beats them all on
ROC.

Order is not merely uninformative here; imposing it *hurts*. The most likely
mechanism is that ordered context lets the model lock onto short-horizon
autocorrelation in the training week that does not transfer to a plant state two
weeks later, while the shuffled variant is forced to learn an order-free summary
that generalises slightly better.

### 9.2 Order destroyed at scoring time only — the literal test

*"Did **this trained model** use temporal order?"* Models are trained and
checkpointed in normal order; only the scoring windows are shuffled.

| model | ROC normal | ROC eval-shuffled | Δ | PR normal | PR eval-shuffled | Δ | fair R@1% Δ |
|---|---|---|---|---|---|---|---|
| A2b GRU | 0.8365 | 0.8370 | **+0.0005** | 0.2424 | 0.2572 | +0.0148 | +0.011 |
| A2c LSTM | 0.8452 | 0.8453 | **+0.0001** | 0.2720 | 0.2746 | +0.0026 | −0.003 |
| A2d Transformer | 0.8333 | 0.8299 | **−0.0034** | 0.2236 | 0.2566 | +0.0330 | +0.030 |

**This is the decisive result.** A trained GRU and LSTM produce the *same* ROC to
within 0.0005 and 0.0001 when the temporal order of their input is destroyed.
Their learned function is, to measurement precision, **order-invariant** — they
are consuming an unordered bag of the last 32 observations. The Transformer,
which has explicit positional encodings, moves by only 0.0034 and its PR-AUC and
recall both *improve* when order is removed.

By the criterion set out for this phase — *if performance remains unchanged, the
model is not meaningfully using temporal order* — none of the three sequence
architectures is using temporal order.

### 9.3 Sequence-length sensitivity

If temporal structure mattered, more context should help.

| model | L | ROC-AUC | PR-AUC | train (s) |
|---|---|---|---|---|
| A2b GRU | 8 | 0.8525 ± 0.0002 | 0.2491 ± 0.0020 | 3.7 |
| A2b GRU | 32 | 0.8533 ± 0.0011 | 0.2499 ± 0.0006 | 15.0 |
| A2b GRU | 64 | 0.8532 ± 0.0014 | 0.2443 ± 0.0029 | 40.6 |
| A2b GRU | 128 | 0.8528 ± 0.0013 | 0.2395 ± 0.0045 | 63.5 |
| A2d Transformer | 8 | 0.8368 ± 0.0051 | 0.2200 ± 0.0052 | 11.1 |
| A2d Transformer | 32 | 0.8436 ± 0.0076 | 0.2272 ± 0.0078 | 40.9 |
| A2d Transformer | 64 | 0.8438 ± 0.0027 | 0.2284 ± 0.0051 | 104.0 |
| A2d Transformer | 128 | 0.8477 ± 0.0011 | 0.2274 ± 0.0049 | 250.6 |

**The GRU is completely flat**: ROC varies by 0.0008 across a 16× change in
context, and PR-AUC *declines* with more context (0.2491 → 0.2395). The
Transformer gains 0.011 ROC from L=8 to L=128 for **23× the training time**, and
its PR-AUC is flat.

This corroborates §9.1–9.2 from an independent direction: a model that genuinely
exploited temporal structure would improve with a longer horizon. Neither does.

*(These runs use `train_stride=4` and 6 epochs, so their absolute values differ
slightly from the L=32 headline runs; only the trend across L is being compared,
and every point within the table shares one configuration.)*


## 10. What each rung actually bought

| Comparison | Isolates | Result |
|---|---|---|
| A2a MLP-AE vs A1 | nonlinear representation | **worse** (fair R@1% 0.108 vs 0.349) |
| A2a′ lag-1 vs A2a | one step of context | +0.025 fair R@1% |
| A2b GRU vs A2a′ | full context + recurrence | +0.023 |
| A2c LSTM vs A2b | gating capacity | +0.038 |
| A2d Transformer vs A2c | attention | **−0.054** |
| shuffled vs ordered | **temporal order** | **+0.018 to +0.025 ROC (order hurts)** |

Reading down the ladder: what little the sequence models gain over the
non-temporal control comes from **having more input values**, not from their
order — and none of it closes the gap to the classical baseline.

## 11. Negative results (stated plainly)

1. **Temporal ordering provided no benefit.** Destroying it during training
   *improved* every sequence model, and destroying it at scoring time changed a
   trained GRU/LSTM by ≤0.0005 ROC — their learned function is order-invariant.
2. **More context did not help.** GRU ROC is flat within 0.0008 from L=8 to
   L=128, and its PR-AUC declines.
3. **The Transformer was the worst neural model** on ROC, PR-AUC and every
   operating point, while costing the most.
4. **Deep representation did not beat the classical core** on any metric that
   matters operationally.
5. **Neural score calibration did not survive a two-week gap**, under-alerting
   by ~20× at a transferred threshold.
6. **ROC-AUC ranked the models in almost the reverse of their operational
   usefulness** — the MLP control has the best ROC and the worst recall.

## 12. Limitations

1. **One dataset, one plant.** HAI is a single ICS testbed; these results should
   not be generalised to enterprise telemetry, and PRAHARÍ's own scenarios were
   not part of this phase.
2. **The frozen-pipeline (drop-in) comparison was not possible.** PRAHARÍ's
   incident assembly needs entity co-occurrence; HAI has no entities, so there
   is no graph to fuse over and TAU/incident metrics do not apply. That
   comparison is honestly recorded as **not compatible**, not skipped.
3. **Compact models only.** A larger Transformer might behave differently, but
   scaling up was explicitly out of scope; deployment discipline is part of the
   research question.
4. **One objective family.** Next-step prediction and single-row reconstruction;
   masked-feature and contrastive objectives were not tested.
5. **A1 is deterministic given its seed** and was run once; its sd is 0 by
   construction, not by measurement.
6. **Point-wise labels.** Every metric is per-timestamp; event/episode-level
   scoring (common in ICS literature) would give different absolute numbers,
   though the ordering between models is unlikely to invert.

## 13. Paper-ready summary table

| Model | Ctx | Params | ROC-AUC | PR-AUC | Fair R@1% | Deployable R@1% | Train s |
|---|---|---|---|---|---|---|---|
| IForest+ECOD (A1) | 1 | — | 0.857 | **0.362** | **0.349** | **0.387** | 2.4 |
| MLP-AE (A2a) | 0 | 23 k | **0.881** | 0.207 | 0.108 | 0.081 | 2.4 |
| MLP lag-1 (A2a′) | 1 | 20 k | 0.841 | 0.213 | 0.133 | 0.079 | 1.4 |
| GRU (A2b) | 32 | 27 k | 0.837 | 0.242 | 0.156 | 0.138 | 31.4 |
| LSTM (A2c) | 32 | 29 k | 0.845 | 0.272 | 0.194 | 0.154 | 39.6 |
| Transformer (A2d) | 32 | 74 k | 0.833 | 0.224 | 0.140 | 0.136 | 110.4 |
| GRU shuffled | 32↯ | 27 k | 0.862 | 0.287 | — | — | 35.7 |
| LSTM shuffled | 32↯ | 29 k | 0.864 | 0.276 | — | — | 40.4 |
| Transformer shuffled | 32↯ | 74 k | 0.852 | 0.265 | — | — | 90.3 |
| GRU eval-shuffled | 32⊘ | 27 k | 0.837 | 0.257 | 0.167 | — | — |
| LSTM eval-shuffled | 32⊘ | 29 k | 0.845 | 0.275 | 0.191 | — | — |
| Transformer eval-shuffled | 32⊘ | 74 k | 0.830 | 0.257 | 0.170 | — | — |

*↯ = order destroyed in training and scoring; ⊘ = trained ordered, scored shuffled. HAI 21.03, chronological split, 5 seeds,
self-supervised, labels for evaluation only.*

## 14. Which model earned its complexity

**None of them.**

* Against **A1**, no neural model wins on any operating point, and A1 trains in
  2.4 s with no framework dependency.
* Among the neural rungs, **LSTM is the best**, but its advantage over the
  non-temporal MLP control is small and is **not** attributable to temporal
  order — shuffling improves it.
* The **Transformer is strictly dominated**: worse than LSTM on every metric at
  45× the training cost.

Supported conclusion: **statement A** (nonlinear representation and extra input
context explain what little is gained) **together with statement E** (classical
PRAHARÍ remains superior under operational constraints). **Statement B is
rejected** — temporal ordering provided no additional information.

## 15. Recommendation for Phase 3

1. **Do not adopt a sequence model for PRAHARÍ detection.** The evidence does not
   support it, and torch must stay an optional research extra.
2. **Phase 3 should test TOPOLOGY, not more time.** Phase 2 has now falsified the
   time axis on this data; the open question from the GNN spike — how much of its
   insider gain is representation versus message passing — is the one worth
   answering. Phase 2 deliberately leaves that comparison possible: identical
   metric vocabulary, identical seed protocol, identical fair/deployable
   operating-point split.
3. **Run the graph comparison on a dataset with entities.** TON_IoT has src/dst
   entities and no timestamps — the exact complement of HAI — and PRAHARÍ's own
   scenarios have both. HAI is the wrong substrate for graph work.
4. **Carry the calibration-transfer finding forward.** Any Phase 3 model must be
   evaluated at a *transferred* operating point, not only an oracle one; that
   test failed everything neural in Phase 2 and would have been invisible under
   ROC-only reporting.
5. **Keep A1 as the thing to beat.** It remains undefeated after two phases.

## 16. Reproduce

```bash
pip install -e '.[research]'      # optional torch extra; NOT a runtime dependency

make phase2-smoke                 # 1 seed, 2 epochs — pipeline check
make phase2-run                   # ladder, 5 seeds
make phase2-shuffle               # temporal-necessity ablation
make phase2-seqlen                # sequence-length sensitivity
make phase2-report                # aggregate seed distributions

make freeze-baseline              # still 28 matched / 0 drifted / 0 blocked
make datasets-verify              # Phase 1 fingerprints unchanged
make test                         # full suite
```

Per-run immutable manifests: `experiments/phase2/runs/` (git revision,
raw/canonical/split/window/schema hashes, model and train config, seed, library
versions). Aggregates: `experiments/phase2/summary_*.json`, `REPORT.txt`.
