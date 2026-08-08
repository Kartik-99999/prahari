# Phase 4 — OT topology attribution and precision

**Branch:** `sentinel-phase4-ot-fusion` · **Baseline:** `baseline-v1` @ `796adbf`
**Status:** complete. `freeze-baseline` remains 28 matched / 0 drifted / 0 blocked.

> **Headline — Outcome A **and** C. The GCN is not needed.**
> A **zero-parameter, deterministic graph statistic** matches or beats the GCN on
> every metric on the OT scenario, and the honestly-selected configuration lifts
> incident recall from the incumbent's **4/30 to 24/30 at identical precision
> (0.800)** with no training, no torch and no seeds.
>
> OT topology **is** semantic — it survives random, degree-preserving *and*
> relation-preserving controls — but the useful part is the **`user` pivot**, not
> the `host` family that supplies 99.7% of the edges.
>
> The mechanism is identifiable: an engineering account appearing on a host it
> never normally uses, combined with Modbus **writes** to PLCs that are otherwise
> only read.

---

## 1. What Phase 4 was asked to settle

Phase 3 found topology useful in exactly one domain (OT/Modbus). Phase 4 asks
whether that gain is **A** meaningful topology, **B** sparsification, **C**
removal of a dominant noisy relation, **D** nonlinear graph representation,
**E** simple statistical fusion, **F** scenario-specific structure — and above
all whether it can be turned into an operationally useful detector.

**No new architecture was built.** No GAT, HGT, TGN, Graph Transformer or
Transformer. The GCN is unchanged from Phase 3.

## 2. Frozen inputs

UEBA features and weights, model parameters, TAU (0.90), PR_ALPHA (0.85),
incident assembly, incident scoring, labels and scenario generation are all
untouched — asserted by test. The **only** thing that varies is the graph/fusion
mechanism.

```
scenario yaml sha256   packages/scenario/ot_scenario.yaml
events sha256          data/ot/events.jsonl
features sha256        data/ot/ueba_features.csv      (17 model columns + anomaly_score)
scores sha256          data/ot/ueba_scores.csv
ground truth sha256    data/ot/ground_truth.json      (30 malicious of 1 330)
```
Recorded in every run manifest under `provenance.input_fingerprints`.

## 3. Two structural facts that drive everything

Both measured, not assumed:

1. **The OT graph is a host clique.** Five hosts and five users over 1 330
   events. **34 963 of 35 065 edges (99.7%) carry the `host` pivot**, relation
   entropy is **0.097 bits**, mean degree 52.7.
2. **The PLC is not a graph pivot at all.** `services.graph.fuse.load_event_data`
   emits an `extip` entity only for **non-internal** addresses, and PLCs live on
   the internal OT segment. Two events writing to the same controller are
   adjacent only if they happen to share a host or user.

Phase 4 therefore adds a declared `plc` pivot (internal Modbus destination) as a
graph-construction change — the one thing this phase is allowed to vary. It is
never fabricated: a test asserts the pivot appears only where a Modbus
destination genuinely exists.

## 4. TABLE 1 — relation attribution (deterministic, non-ML fusion)

| pivot subset | edges | ROC | PR-AUC | incident | inc precision |
|---|---|---|---|---|---|
| `R01_all` | 35 065 | 0.9261 | 0.3083 | 22/30 | 0.846 |
| `R07_host_only` | 34 963 | 0.9139 | 0.2482 | 20/30 | 0.833 |
| **`R03_user_only` = `R02_no_host`** | 34 780 | **0.9349** | 0.3700 | **23/30** | **0.852** |
| `R11_plc_only` | 37 671 | 0.9112 | 0.2949 | 24/30 | 0.600 |
| **`R12_user_plc` = `R14_no_host+plc`** | 63 493 | **0.9422** | 0.3179 | **24/30** | 0.800 |
| `R15_host_plc` | 63 617 | 0.9259 | 0.2383 | 23/30 | 0.793 |

**Reported unavailable rather than invented:** `extip` has no entities in the OT
scenario (no external C2 by design); `process` and `file` pivots exist but
produce **zero** edges (process keys embed the pid so they never repeat; only
three file paths appear). The requested AUTH / CONNECTED_TO / STARTED / ACCESSED
/ REACHED subsets are **Neo4j relationship types, not fusion pivots** — the
similarity graph joins events by shared *entity*, so those subsets do not exist
in this mechanism and are not simulated.

Note `R02_no_host` ≡ `R03_user_only` here: with process and file contributing no
edges, "remove host" and "user only" are the same graph.

## 5. TABLE 2 — host dominance

| graph | edges | host% | deg mean | deg max | comps | entropy | mal-nbr | ben-nbr | enrichment |
|---|---|---|---|---|---|---|---|---|---|
| all | 35 065 | 99.7% | 52.7 | 81 | 5 | 0.097 | 0.3350 | 0.0179 | **18.7×** |
| host only | 34 963 | 100% | 52.6 | 81 | 5 | 0.000 | 0.2935 | 0.0169 | 17.4× |
| **user only** | 34 780 | 0% | 52.3 | 71 | 6 | 0.000 | **0.3846** | 0.0135 | **28.5×** |
| plc only | 37 671 | 0% | 56.6 | 89 | 218 | 0.000 | 0.0012 | 0.0119 | **0.1× (anti)** |
| user + plc | 63 493 | 0% | 95.5 | 134 | 1 | 1.444 | 0.2386 | 0.0204 | 11.7× |

*(malicious-neighbour fraction is descriptive only — labels never enter a model.)*

**The `user` pivot has the highest malicious-neighbour enrichment (28.5×), the
`host` family is weaker (17.4×), and the `plc` pivot alone is *anti*-enriched
(0.1×)** — PLC co-occurrence mostly links benign 24/7 polling. That is precisely
why user-only wins alone, and why the PLC pivot helps only in combination: it
collapses 218 components into 1, bridging write events across controllers.

**Verdict on host edges: redundant and diluting, not actively harmful.** Removing
them improves every metric slightly (ROC 0.9261→0.9349, incident 22→23,
precision 0.846→0.852) but the graph does not collapse without them.

## 6. TABLE 3 — the decisive comparison: GCN vs non-ML fusion

Same graph, same inputs, same frozen downstream.

| graph | fusion | ROC | PR-AUC | incident | inc precision | params |
|---|---|---|---|---|---|---|
| full | **B0 incumbent anomaly-lift** | 0.8029 | 0.0531 | **4/30** | 0.800 | 0 |
| full | F1 neighbour mean | 0.9261 | 0.3083 | 22/30 | 0.846 | 0 |
| full | F2 neighbour max | 0.9418 | 0.4009 | 23/30 | 0.511 | 0 |
| full | F6 personalized PR | 0.8476 | 0.1410 | 12/30 | 1.000 | 0 |
| full | **GCN** | 0.9603 ± 0.0007 | 0.3815 | 25/30 | 0.391 ± 0.010 | 3 793 |
| **host-pruned** | **F3 degree-norm mass** | **0.9826** | **0.7795** | **27/30** | **0.540** | **0** |
| host-pruned | F1 neighbour mean | 0.9349 | 0.3700 | 23/30 | **0.852** | 0 |
| host-pruned | F5 anomaly-lift | 0.8681 | 0.0899 | 15/30 | 0.882 | 0 |
| host-pruned | GCN | 0.9593 ± 0.0008 | 0.3694 | 25/30 | 0.381 ± 0.010 | 3 793 |

**A zero-parameter statistic beats the GCN on every axis**: ROC 0.9826 vs
0.9593, PR-AUC 0.7795 vs 0.3694 (2.1×), incident recall 27 vs 25, and incident
precision 0.540 vs 0.381. The GCN's seed sd is ≤0.001, so this is not noise.

**The incumbent's problem is the lift formula, not the graph.** `F5` reproduces
PRAHARÍ's exact anomaly-lift mathematics on every graph and is the worst
performer everywhere (PR-AUC 0.05–0.09). Dividing personalized PageRank by
uniform PageRank cancels the attack's own heat in a dense neighbourhood — the
same failure Phase 2's diagnostic identified. Replacing that one formula with a
neighbour mean, on the *unchanged* graph, moves incident recall from 4/30 to
22/30 at higher precision.

## 7. TABLE 4 — real vs randomised topology

| graph | topology | ROC | PR-AUC | incident | inc precision |
|---|---|---|---|---|---|
| full | **real** | **0.9261** | 0.3083 | **22.0/30** | **0.846** |
| full | random | 0.8916 ± 0.0047 | 0.3453 | 21.4/30 | 0.616 ± 0.026 |
| full | degree-preserving | 0.8910 ± 0.0040 | 0.3461 | 21.0/30 | 0.609 ± 0.031 |
| full | relation-preserving | 0.8933 ± 0.0063 | 0.3561 | 21.4/30 | 0.626 ± 0.018 |
| user only | **real** | **0.9349** | 0.3700 | **23.0/30** | **0.852** |
| user only | random | 0.8925 ± 0.0053 | 0.3374 | 21.4/30 | 0.617 ± 0.040 |
| user only | degree-preserving | 0.8867 ± 0.0085 | 0.3292 | 20.6/30 | 0.588 ± 0.048 |
| user only | relation-preserving | 0.8913 ± 0.0051 | 0.3506 | 21.2/30 | 0.601 ± 0.040 |

**This is the result Phase 3 could not obtain elsewhere.** Real OT topology beats
all three randomised controls, and the gap is largest exactly where it matters
operationally: **incident precision 0.852 vs 0.588–0.626**, roughly +0.24 against
a seed sd of ≤0.048. Randomised topology recovers most of the *recall* (21 of 23)
but bleeds precision — so the semantic structure is what keeps the incident clean.

**OT topology is semantic, not merely smoothing.**

## 8. TABLE 5 — sparsification curve

| rule | keep | edges | ROC | PR-AUC | incident | inc precision |
|---|---|---|---|---|---|---|
| host_first | 100% | 35 065 | 0.9261 | 0.3083 | 22/30 | 0.846 |
| host_first | 50% | 17 532 | 0.9283 | 0.3182 | 23/30 | 0.821 |
| **host_first** | **25%** | **8 766** | **0.9351** | 0.3688 | **23/30** | **0.852** |
| host_first | 5% | 1 753 | 0.9270 | 0.2327 | 23/30 | 0.767 |
| **lowest_weight** | **25%** | **8 766** | **0.9363** | **0.4322** | **23/30** | **0.852** |
| random | 25% | 8 766 | 0.9165 | 0.3008 | 21/30 | 0.778 |
| random | 5% | 1 753 | 0.8944 | 0.2555 | 19/30 | 0.487 |

**The best graph is a quarter of the size of the full one.** Informed deletion
(host-first or lowest-weight) *improves* on the full graph at 25% of the edges;
random deletion degrades monotonically. At 5% (1 753 edges, a 20× reduction)
informed pruning still holds 23/30 while random collapses to 19/30 at precision
0.487.

That divergence between informed and random deletion is independent evidence
that the retained structure is meaningful.

## 9. TABLE 6/7 — operational trade-off and calibration

| arm | malicious | incident size | false pos | inc precision | alerts @TAU |
|---|---|---|---|---|---|
| B0 incumbent | 4.0/30 | 5 | 1 | 0.800 | 134 |
| GCN (full) | 25.0/30 | 64 | 39 | 0.391 | 134 |
| F1 neighbour mean (pruned) | 23.0/30 | 27 | 4 | **0.852** | 134 |
| F3 degree-norm (pruned) | 27.0/30 | 50 | 23 | 0.540 | 134 |
| **SELECTED user+plc, F1** | **24.0/30** | 30 | 6 | **0.800** | 134 |

Alert volume at the frozen operating point is identical (134) across all arms
because `fused_score` is percentile-ranked and TAU selects the top 10% — so the
frozen comparison is purely about **composition**, and the Phase 2 calibration
failure cannot recur here.

Calibration (all arms): requested 0.001 → actual 0.0015; requested 0.010 →
actual 0.0100; requested 0.050 → actual 0.0500. Thresholds transfer exactly.

**The precision problem from the original spike is solved.** The GCN buys 25/30
at precision 0.391 (39 false positives); the selected non-ML fusion buys 24/30 at
precision 0.800 (6 false positives) — **one fewer detection for 33 fewer false
positives**.

## 10. TABLE 8 — efficiency, and the depth ablation

| arm | edges | params | train | inference | deterministic |
|---|---|---|---|---|---|
| non-ML fusions | 8 766–63 493 | **0** | **none** | ~0.1 s | **yes** |
| GCN | 35 065 | 3 793 | 1.2 s × 5 seeds | 0.002 s | no |

Depth (non-ML k-hop diffusion, full graph): 1-hop ROC 0.9194 / 23-30 ·
2-hop 0.9211 / 22-30 · 3-hop 0.9200 / 22-30.

**1-hop propagation suffices.** Deeper diffusion does not improve detection and
slightly reduces incident recall. The GCN's `features_only` and `self_loop_only`
arms are numerically identical (0.8125 ± 0.0224), reconfirming that the graph —
not the network — supplies the lift.

## 11. TABLE 9 — why topology helps OT (motif analysis, descriptive only)

| motif | malicious | benign | malicious share |
|---|---|---|---|
| `eng.1 → SCADA01` | 6 | **0** | **1.000** |
| `eng.1 → EWS01` | 24 | 82 | 0.226 |
| `hist.svc → HIST01` | 0 | 294 | 0.000 |
| `op.1 → HMI01` / `op.2 → HMI02` | 0 | 336 each | 0.000 |
| `EWS01 → PLC-01/02/03, WRITE` | 4 each | **0** | **1.000** |
| `SCADA01 → PLC-01/02, WRITE` | 2 each | **0** | **1.000** |
| `EWS01 → PLC-01, read` | 0 | 3 | 0.000 |

The supported explanation: **an engineering account operating on a host it never
normally uses (`eng.1 → SCADA01`, 6/6 malicious) combined with Modbus WRITE
operations to controllers that benign traffic only ever reads.** Every
`host → PLC → write` motif in this scenario is 100% malicious; every
operator/service account stays on its own host.

That is why the `user` pivot carries the signal: it links the abused account's
activity across two hosts, which is exactly the deviation. This is explanatory
analysis — no motif was turned into a classifier.

## 12. Label-free selection and generalization

**Selection never touched the frozen scenario.** Eight candidate configurations
were ranked on **three independent OT scenarios** generated from the same frozen
generator (seeds 4242 / 777 / 31337, disjoint event ids — asserted by test), then
the winner was evaluated **once** on the frozen seed-1337 scenario.

| dev rank | candidate | mean criterion |
|---|---|---|
| 1 | **`user+plc` pivots, F1 neighbour mean** | **1.0389** |
| 2 | `user+plc`, F4 k-hop | 1.0366 |
| 3–4 | `no_host` / `user`, F1 | 1.0349 |
| 5 | full, F1 | 0.9771 |
| 6 | `user+plc`, F3 degree-norm | 0.8084 |
| 8 | full, F5 anomaly-lift (**incumbent**) | 0.3333 |

Single frozen evaluation: **24/30 at precision 0.800**, versus the incumbent's
**4/30 at precision 0.800**.

**An honest caveat that matters:** `F3 degree-norm` on the pruned graph reaches
**27/30** on the frozen scenario — the best number in this phase — but it ranked
**6th** on dev. Selecting it would have been test-peeking, so the defensible
result is 24/30, not 27/30. The gap between "best on test" and "selectable" is
itself evidence for why §O exists.

**Generalization:** the ordering is stable across all three independent OT
environments — every non-lift fusion scores ≈1.03–1.05 while the incumbent scores
0.333 — so the effect is not an artefact of one generated scenario. All four
scenarios come from **one generator and one plant topology**, so this is
*within-generator* generalization. **Topology effect demonstrated on one
controlled OT environment family; external generalization remains unverified.**

## 13. Answers to the twelve required questions

1. **Does OT topology genuinely carry security information?** **Yes.** Real
   topology beats random, degree-preserving *and* relation-preserving controls,
   most clearly on incident precision (0.852 vs 0.588–0.626).
2. **Semantic or smoothing?** **Semantic.** Randomised graphs recover most recall
   but lose ~0.24 precision, and informed sparsification beats random
   sparsification at every level.
3. **Which relation carries the signal?** **`user`** — 28.5× malicious-neighbour
   enrichment vs 17.4× for `host`. `plc` alone is anti-enriched but valuable in
   combination (218 components → 1).
4. **Is the dominant host relation harmful?** **Redundant and diluting, not
   harmful.** Removing 99.7% of edges improves every metric slightly.
5. **Can a simple non-neural method reproduce the GCN?** **Yes — and beat it.**
   F3 on the pruned graph: ROC 0.9826 / PR 0.7795 / 27-30 / precision 0.540 vs
   the GCN's 0.9593 / 0.3694 / 25-30 / 0.381, with zero parameters.
6. **Does pruning improve precision?** Modestly on its own (0.846 → 0.852);
   the large precision win comes from **replacing the lift formula**.
7. **What is the smallest useful graph?** **~8 766 edges (25%)**, and 1 753 (5%)
   still holds 23/30 under informed pruning.
8. **Does 1-hop suffice?** **Yes.** 2- and 3-hop add nothing.
9. **Does it generalize?** Within the generator family, yes (3 independent
   scenarios). Beyond it, **unverified**.
10. **Is GCN complexity justified?** **No.** It is dominated by a zero-parameter
    statistic on every metric.
11. **Conditional graph fusion for OT?** Yes — as a **non-neural** fusion, and
    it should be evaluated for the IT scenarios too before any flag is shipped.
12. **Is another neural architecture justified?** **No.** Nothing here is limited
    by model class.

**Outcome A and C.** A simple graph statistic matches the GCN (A), and the major
contribution is graph construction and fusion choice rather than deep learning (C).

## 14. Negative and null results

1. **The GCN is dominated** by a zero-parameter statistic on the very domain
   Phase 3 identified as its best case.
2. **PRAHARÍ's own anomaly-lift formula is the weakest fusion tested**, on every
   graph (PR-AUC 0.05–0.09). The incumbent's 4/30 is a *fusion-formula* failure,
   not a graph failure.
3. **The PLC pivot alone is anti-enriched** — the obvious "connect events by
   controller" idea does not work by itself.
4. **Host pruning is not the big win** it appeared to be in Phase 3's PR-AUC
   jump; most of that jump came from changing which fusion was applied.
5. **The best-on-test configuration (27/30) was not selectable** without peeking.
6. Deeper propagation (2-hop, 3-hop) does not help.

## 15. Limitations

1. **One generator, one plant topology.** Four scenarios, all synthetic, 30
   malicious events each. No independent real OT capture was available;
   fabricating one was not an option.
2. **Small counts.** 30 malicious events per scenario — differences of 1–2
   incidents are within scenario noise, and no significance is claimed.
3. **The `plc` pivot is a construction change**, declared and hashed, but it
   means the selected configuration is not the frozen production graph.
4. **Deterministic arms have no seed variance** by construction; they are
   compared against GCN means with sd reported, never against a single seed.
5. **TON_IoT was not re-used here** — Phase 3 already showed no topology effect,
   and its 76.3% attack rate makes it unsuitable for this objective. The
   rebalance remains an **evaluation control**, not a realistic prevalence.

## 16. Recommendation for Phase 5

1. **Do not ship the GCN.** It is dominated on its own best domain. Torch stays a
   research-only extra.
2. **Prototype a non-neural OT fusion flag** (`PRAHARI_OT_FUSION=neighbour_mean`,
   default OFF): `user` (+`plc`) pivots, 1-hop weighted neighbour mean, measured
   before/after exactly like ML-1..ML-4. Expected effect on the frozen OT
   scenario: incident recall 4/30 → 24/30 at unchanged precision.
3. **Investigate the anomaly-lift formula itself.** It is the weakest fusion on
   every graph tested and is currently PRAHARÍ's default on *all* scenarios. Test
   the neighbour-mean replacement on s1 and s2 under the frozen contract before
   changing any default — this may be the highest-value finding of the whole
   programme and it is not OT-specific.
4. **Get an independent OT capture** before claiming general OT capability.
5. **Keep the randomised-topology controls permanently.** They are what separated
   this result from Phase 3's.

## 17. Reproduce

```bash
pip install -e '.[research]'
make phase4-relations   # Table 1 + host dominance
make phase4-fusion      # Table 3: GCN vs six non-ML fusions
make phase4-controls    # Table 4: random / degree- / relation-preserving
make phase4-sparsify    # Table 5
make phase4-depth       # depth ablation
make phase4-motifs      # Table 9
make phase4-select      # label-free selection, then ONE frozen evaluation
make phase4-report      # all nine tables
make freeze-baseline    # still 28 matched / 0 drifted / 0 blocked
make test
```

Dev scenarios are regenerated with
`python -m packages.scenario.ot_scenario --seed {4242,777,31337}` followed by the
frozen feature/score pipeline. Per-run manifests in `experiments/phase4/runs/`.
