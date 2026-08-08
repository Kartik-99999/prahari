# Phase 5 — Cross-scenario fusion attribution

**Branch:** `sentinel-phase5-fusion-attribution` · **Baseline:** `baseline-v1` @ `796adbf`
**Status:** complete. `freeze-baseline` remains 28 matched / 0 drifted / 0 blocked.

> **Headline — Outcome A, with a large and uncomfortable qualifier.**
>
> **Yes: anomaly-lift is the weak component, and it is weak everywhere.** One
> zero-parameter operator, selected on independent dev scenarios without ever
> touching a test set, improves **both** frozen scenarios on every axis
> including precision:
>
> | | incumbent F0 | **selected F5b** |
> |---|---|---|
> | s1 APT | 13/13 · prec 0.217 · PR-AUC 0.239 | 13/13 · prec **0.224** · PR-AUC **0.440** |
> | s2 insider | **31/45** · prec 0.215 · PR-AUC 0.101 | **45/45** · prec **0.227** · PR-AUC **0.639** |
>
> **But the qualifier matters more than the headline: on s1 and s2, applying NO
> fusion at all beats every fusion operator on ROC-AUC, PR-AUC and recall at
> every FPR budget.** Graph diffusion is not adding information on the IT
> scenarios — the incumbent is merely the most destructive way of not adding it.
>
> The mechanism is identified: **anomaly-lift buries 69% of malicious events on
> s1, 87% on s2 and 100% on OT** beneath the benign 99th percentile.

---

## 1. Hypothesis

Phase 4 found that replacing anomaly-lift with a neighbour aggregation on the
*same* OT graph moved incident recall 4/30 → 22/30. **H:** anomaly-lift is a
general PRAHARÍ weakness, not an OT quirk.

**No new model was built.** No GAT/HGT/TGN/Transformer/GRU/LSTM/LLM/RAG. Every
operator is deterministic, zero-parameter and torch-free — asserted by test.

## 2. Frozen inputs, proved programmatically

UEBA features and scores, graph construction, TAU (0.90), PR_ALPHA (0.85),
incident assembly and scoring, and labels are untouched. **`assert_frozen_inputs`
aborts the run** unless every arm within a scenario shares one graph SHA-256, one
anomaly-score SHA-256 and one TAU. It passed on every batch.

| scenario | events | edges | malicious | graph sha256 | anomaly sha256 |
|---|---|---|---|---|---|
| s1 | 2 128 | 96 973 | 13 | `06e5d851ae59b79e…` | `f4cf9a9068fa8a8c…` |
| s2 | 6 762 | 393 249 | 45 | `24703608729d9def…` | `9fb812a4647ea9ab…` |
| OT | 1 330 | 35 065 | 30 | `62eb61ce9f9d8120…` | `5cc5547af27de8b6…` |

**Regression check:** F0 reproduces the published incumbent exactly — s1 13/13 at
precision 0.217, s2 31/45 at 0.215, OT 4/30 at 0.800.

## 3. The formula audit (§P)

| operator | formula | denominator | self | zero-neighbour |
|---|---|---|---|---|
| **F0 anomaly-lift** | `PPR(a)_i / PR_uniform_i` | **uniform PageRank** | implicit (teleport) | ratio ≈ 1 |
| F1 neighbour mean | `mean_j a_j` | `|N(i)|` | **excluded** | fall back to `a_i` |
| F2 degree-norm mass | `a_i + Σ w_ij a_j / √|N(i)|` | `√degree` | additive | fall back to `a_i` |
| F3 neighbour max | `max_j a_j` | none | excluded | fall back to `a_i` |
| F4 neighbour median | `median_j a_j` | none | excluded | fall back to `a_i` |
| F5 weighted blend | `0.5 a_i + 0.5 Σ w_ij a_j / Σ w_ij` | Σ weights | **explicit 50%** | fall back to `a_i` |
| **F5b symmetric degree** | `a_i + Σ_j a_j / √(d_i d_j)` | `√(d_i d_j)` | **additive** | fall back to `a_i` |

The zero-neighbour policy is declared (`fallback_to_own_anomaly_score`), never
silent: scoring an isolated node 0 would punish it for having no edges. Self-loops
are excluded from neighbourhoods so a node's own score cannot leak into its
"neighbourhood".

**F0's denominator is the suspect.** It divides out structural centrality using
the *same* edges that carry the anomaly heat. F2/F5/F5b keep an explicit
self-contribution and only *damp* degree; F1/F3/F4 discard the node's own score
entirely.

## 4. Selection protocol (§M/§N)

Operators were ranked on **six independent dev scenarios** generated from the
frozen generators (s1 and s2, seeds 4242/777/31337 — distinct from the frozen
seeds 42/77). The frozen scenarios were evaluated **once**, after the operator
was frozen. F0 (incumbent) and F_ueba_only (no-fusion floor) were excluded from
selection and reported for reference. A test asserts no frozen scenario is
referenced before the selection block completes.

| rank | operator | mean criterion (s1+s2 dev) |
|---|---|---|
| **1** | **F5b_symmetric_degree** | **1.0604** |
| 2 | F5_weighted_blend | 1.0558 |
| 3 | F3_neighbour_max | 0.5754 |
| 4 | F2_degree_norm_mass | 0.3181 |
| 5 | F4_neighbour_median | 0.2447 |
| 6 | F1_neighbour_mean | 0.1176 |

**MODE A (per scenario) and MODE B (global) selected the same operator** for both
s1 and s2 — the cross-scenario generalization §O asks for.

## 5. TABLE 1 — s1 APT

| operator | ROC | PR-AUC | R@1% | P@1% | incident | inc prec | size |
|---|---|---|---|---|---|---|---|
| **F0 anomaly-lift (incumbent)** | 0.9509 | 0.2389 | 0.308 | 0.154 | 13/13 | 0.217 | 60 |
| F1 neighbour mean | 0.6897 | 0.1819 | 0.231 | 0.120 | 3/13 | 0.079 | 38 |
| F2 degree-norm mass | 0.8924 | 0.1100 | 0.077 | 0.043 | 9/13 | 0.118 | 76 |
| F3 neighbour max | 0.9125 | 0.0352 | 0.077 | 0.026 | 8/13 | 0.038 | 212 |
| F4 neighbour median | 0.6415 | 0.1267 | 0.231 | 0.103 | 3/13 | 0.176 | 17 |
| F5 weighted blend | 0.9951 | 0.5780 | 0.846 | 0.333 | 13/13 | 0.203 | 64 |
| **F5b symmetric degree (selected)** | 0.9897 | 0.4403 | 0.769 | 0.312 | **13/13** | **0.224** | 58 |
| **F_ueba_only (NO fusion)** | **0.9988** | **0.8676** | **1.000** | **0.371** | 13/13 | **0.255** | 51 |

**Anomaly-lift is already adequate on APT recall (13/13) and F5b preserves it**
with better precision (0.224 vs 0.217) and nearly double the PR-AUC. But *no
fusion at all* is better than both on every metric — including incident precision.

## 6. TABLE 2 — s2 insider (the key experiment, §I)

| operator | ROC | PR-AUC | R@1% | incident | inc prec | incident size |
|---|---|---|---|---|---|---|
| **F0 anomaly-lift (incumbent)** | 0.9150 | 0.1005 | 0.133 | **31/45** | 0.215 | 144 |
| F1 neighbour mean | 0.7418 | 0.0122 | 0.000 | 0/45 | 0.000 | 133 |
| F2 degree-norm mass | 0.8055 | 0.0263 | 0.089 | 6/45 | 0.025 | 237 |
| F3 neighbour max | 0.9140 | 0.0681 | 0.244 | 22/45 | 0.075 | 292 |
| F4 neighbour median | 0.7714 | 0.0282 | 0.000 | 14/45 | 0.059 | 238 |
| F5 weighted blend | 0.9948 | 0.4368 | 0.822 | 45/45 | 0.202 | 223 |
| **F5b symmetric degree (selected)** | 0.9970 | 0.6385 | 0.956 | **45/45** | **0.227** | **198** |
| **F_ueba_only (NO fusion)** | **0.9987** | 0.7395 | **1.000** | 45/45 | 0.200 | 225 |

**§I answered: yes — 45/45 is recovered with BETTER precision than the
incumbent (0.227 vs 0.215) and a smaller incident.** For context, Phase 3's GCN
also reached 45/45 but at precision **0.137** in a **328-event** incident. The
zero-parameter operator beats it by 0.09 precision and 130 fewer events.

Note the sharp split among operators: those that keep the node's own score
(F5, F5b) reach 45/45; those that discard it (F1, F3, F4) collapse to 0–22/45.
**The self-contribution, not the neighbourhood, is doing most of the work.**

## 7. TABLE 3 — OT regression check

| operator | ROC | PR-AUC | incident | inc prec | Phase 4 reference |
|---|---|---|---|---|---|
| F0 anomaly-lift | 0.8029 | 0.0531 | 4/30 | 0.800 | ✓ exact match |
| F2 degree-norm mass | 0.9333 | 0.6080 | 20/30 | 0.444 | ✓ exact match (full graph) |
| F5 weighted blend | 0.9261 | 0.3083 | 22/30 | 0.846 | ✓ exact match |
| F_ueba_only | 0.8951 | 0.3468 | 22/30 | 0.595 | — |

Phase 4's headline **27/30** was measured on the **host-pruned** graph, which is a
different topology; Phase 5's matrix uses the frozen full graph, so 20/30 is the
correct comparison and it matches exactly. No re-optimisation was performed.

**On OT — unlike s1/s2 — fusion genuinely beats no-fusion**: at a 1% FPR budget
F2 recovers 0.633 of malicious events vs UEBA-only's 0.500.

## 8. TABLE 5 — real vs random topology (§L)

| scenario | operator | real | random | degree-preserving |
|---|---|---|---|---|
| s1 | F0 | 0.9509 / 13-13 / **0.217** | **0.9966** / 13-13 / 0.240 | 0.9956 / 13-13 / 0.151 |
| s1 | F5b | 0.9897 / 13-13 / 0.224 | **0.9983** / 13-13 / 0.240 | 0.9950 / 13-13 / **0.520** |
| s2 | F0 | 0.9150 / **31-45** / 0.215 | **0.9964** / **45-45** / 0.213 | 0.9919 / 45-45 / 0.165 |
| s2 | F5b | 0.9970 / 45-45 / 0.227 | 0.9979 / 45-45 / 0.212 | **0.9982** / 45-45 / **0.421** |
| OT | F5b | 0.8974 / 19-30 / **0.864** | 0.8919 / 20.7-30 / 0.591 | 0.8246 / 18.7-30 / 0.767 |

**This is the most diagnostic table in the phase.** On s1 and s2, a **random**
graph is as good as or better than the real one for every operator — and
**randomising the graph repairs the incumbent** (s2: 31/45 → 45/45). The
incumbent's failure is caused by *real* structure: its denominator is driven by
genuine benign hubs.

On OT the ordering inverts for precision (real 0.864 vs random 0.591),
consistent with Phases 3 and 4: **semantic topology matters in OT and nowhere
else tested.**

## 9. TABLE 6 — degree strata and the mechanism (§Q/§R)

Malicious events are systematically **lower-degree** than benign: s1 43.2 vs
91.4, OT 36.4 vs 53.1 (s2 is level, 124 vs 116). Because these graphs are dense,
essentially all malicious events fall in the `d>20` bucket, so degree
stratification is uninformative here — an honest null.

The decisive column is **`buried%`** — the share of malicious events scoring
below the benign 99th percentile, i.e. pushed under any 1% FPR threshold:

| operator | s1 buried | s2 buried | OT buried |
|---|---|---|---|
| **F0 anomaly-lift** | **69.2%** | **86.7%** | **100%** |
| F1 neighbour mean | 76.9% | 100% | 100% |
| F2 degree-norm mass | 92.3% | 91.1% | **36.7%** |
| F5 weighted blend | 15.4% | 17.8% | 56.7% |
| **F5b symmetric degree** | 23.1% | **4.4%** | 66.7% |
| F_ueba_only | **0%** | **0%** | 50.0% |

**This is why anomaly-lift fails.** It is not that it fails to amplify — hub
amplification is mildly *negative* for every operator — it is that the ratio
actively **suppresses** the low-degree malicious events into the benign bulk. On
OT it buries 100% of them, which is exactly why its recall at 1% FPR is 0.000.

## 10. TABLE 10 — relation ablation for F5b

| scenario | variant | ROC | PR-AUC | incident | inc prec | size | edges |
|---|---|---|---|---|---|---|---|
| s1 | all | 0.9897 | 0.4403 | 13/13 | 0.224 | 58 | 96 973 |
| s1 | `user` | — | — | — | — | — | **UNAVAILABLE** (external mode) |
| s1 | no-host | — | — | — | — | — | 0 edges |
| s2 | all | 0.9970 | 0.6385 | 45/45 | 0.227 | 198 | 393 249 |
| s2 | **no-user** | 0.9859 | 0.8316 | 40/45 | **0.727** | **55** | 184 680 |
| s2 | no-host | 0.9993 | **0.9558** | 45/45 | 0.158 | 284 | 2 426 |
| OT | all | 0.8974 | 0.3213 | 19/30 | 0.864 | 22 | 35 065 |
| OT | **no-host** | 0.9642 | 0.7209 | **27/30** | 0.551 | 49 | 102 |

s1 runs in **external** fusion mode, so the `user` pivot is absent by design and
removing `host` leaves zero edges — reported as unavailable, never fabricated.

A notable operational option not selected: on s2, **dropping the `user` pivot
gives 40/45 in a 55-event incident at precision 0.727** — five fewer detections
for a 3.6× cleaner incident. It was not chosen because the selection criterion
weights recall first; a precision-first deployment might prefer it.

## 11. Calibration and efficiency

Requested vs actual FPR matches essentially exactly for every operator (0.010 →
0.0100), because all operators are percentile-ranked — the Phase 2 calibration
failure cannot recur. Every operator is **zero-parameter**, deterministic, and
runs in well under a second on the largest graph (s2, 393 k edges). No torch.

## 12. Answers to the thirteen required questions

1. **Is anomaly-lift the weak component?** **Yes**, and it is weak in all three
   scenarios. It buries 69–100% of malicious events below the benign p99.
2. **Does neighbour fusion improve s1?** Marginally: 13/13 preserved,
   precision 0.217→0.224, PR-AUC 0.239→0.440. Recall was already saturated.
3. **Does it improve s2?** **Substantially: 31/45 → 45/45 at better precision.**
4. **45/45 with better precision?** **Yes** — 0.227 vs 0.215, in a 198-event
   incident (vs the GCN's 328 at 0.137).
5. **Does it preserve 13/13 APT recall?** **Yes.**
6. **Does one operator generalize?** **Yes** — MODE A and MODE B both chose
   `F5b_symmetric_degree`, selected without test labels.
7. **Does semantic topology matter?** **Only on OT.** On s1/s2 random topology
   equals or beats real.
8. **Operator-driven or graph-driven?** **Operator-driven** on s1/s2;
   graph-driven only on OT.
9. **Does degree normalization matter?** **Yes** — symmetric `√(d_i d_j)`
   normalisation (F5b) beat every alternative in selection, and operators that
   drop the self term (F1/F3/F4) collapse.
10. **Which degree ranges benefit?** Indeterminate — the graphs are too dense for
    meaningful strata; all malicious events are high-degree.
11. **Large enough to change PRAHARÍ?** **Yes for s2** (+14 malicious events at
    better precision). Marginal for s1.
12. **Candidate production configuration:** `F5b_symmetric_degree`
    (`fused_i = percentile(a_i + Σ_j a_j / √(d_i d_j))`) on the existing graph,
    behind a default-OFF flag.
13. **What evidence is missing?** See §14.

**Outcome A**, qualified by a strong **Outcome D** on s1/s2 (random topology
matches real) and **Outcome E** on OT (real topology substantially better).

## 13. Negative findings

1. **No fusion at all beats every fusion operator on s1 and s2** — ROC 0.9988 /
   0.9987 and PR-AUC 0.868 / 0.740, versus the best operator's 0.440 / 0.639.
   Graph diffusion is not adding information on the IT scenarios.
2. **Randomising the graph *repairs* the incumbent** (s2 31/45 → 45/45; OT
   4/30 → 22/30). Its failure is caused by real structure.
3. **Half the operator matrix is actively harmful**: F1, F3 and F4 — all of
   which discard the node's own score — collapse to 0–22/45 on s2.
4. **Degree stratification produced no usable signal** — the graphs are too dense.
5. **Phase 4's 27/30 does not transfer to the full graph** (20/30); it required
   host pruning, which the Phase 5 matrix deliberately does not apply.

## 14. Limitations

1. **The strongest arm is "no fusion", which this phase did not set out to
   test.** Before removing fusion from PRAHARÍ, its purpose — assembling
   *incidents*, not just ranking events — must be evaluated on its own terms.
   Fusion still feeds incident assembly, and s2's incident precision is best
   under F5b (0.227), not under no-fusion (0.200).
2. **Synthetic scenarios only**, 13/45/30 malicious events. Differences of one
   or two incidents are inside scenario noise; no significance is claimed.
3. **Dev and test scenarios share a generator**, so selection generalization is
   within-generator.
4. **Deterministic operators have no seed variance**; only topology controls are
   averaged over seeds (3 seeds, sd reported).
5. **s1 relation ablation is largely unavailable** (external mode).

## 15. Production recommendation

1. **Do not ship anomaly-lift unchanged.** It is the weakest fusion measured in
   every scenario and is currently PRAHARÍ's default everywhere.
2. **Candidate replacement:** `F5b_symmetric_degree`, default **OFF** behind
   `PRAHARI_FUSION=symmetric_degree`, measured before/after exactly like
   ML-1..ML-4. Expected: s2 31/45 → 45/45 at precision 0.215 → 0.227; s1
   unchanged at 13/13 with precision 0.217 → 0.224.
3. **Before adopting, answer the question this phase raised:** run a dedicated
   comparison of *fusion vs no fusion* for incident assembly. If fusion's only
   remaining value is incident construction, that should be measured directly
   rather than inherited.
4. **Keep fusion domain-aware.** Topology is semantic only in OT; on IT
   scenarios the operator matters and the graph does not.
5. **Keep the random-topology control permanently** — it is what exposed the
   incumbent's failure mode.

## 16. Reproduce

```bash
make phase5-devdata     # independent dev scenarios (s1/s2 seeds 4242/777/31337)
make phase5-matrix      # TABLES 1-3, with the frozen-input assertion
make phase5-select      # TABLE 4: MODE A + MODE B, then ONE frozen evaluation
make phase5-controls    # TABLE 5
make phase5-analysis    # TABLES 6, formula audit, score distributions
make phase5-relations   # TABLE 10
make phase5-report      # all ten tables
make freeze-baseline    # still 28 matched / 0 drifted / 0 blocked
make test
```

Per-run manifests in `experiments/phase5/runs/`; the selection record is
`experiments/phase5/operator_selection_manifest.json`.
