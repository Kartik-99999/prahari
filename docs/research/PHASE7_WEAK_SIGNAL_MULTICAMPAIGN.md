# SENTINEL Phase 7 — Weak-Signal Recovery and Multi-Campaign Attribution

**Branch** `sentinel-phase7-weak-signal-multicampaign` (from `sentinel-phase6-incident-assembly` @ `2e21e51`)
**Status** complete · 208 tests pass · `make freeze-baseline` = **28 matched, 0 drifted, 0 blocked**
**New AI introduced** none. Phase 7 adds no model, no learned parameter, and no new scorer.

---

## 1. Question

Phases 5 and 6 measured fusion's *net* effect at a fixed alert budget and found it
negative-to-neutral. Neither tested fusion's **original stated purpose**:

> recover weak signals — malicious events the point detector scores too low to
> alert on, lifted by the anomalous behaviour of their neighbours.

A net-zero result at a fixed budget is consistent with two very different worlds:
fusion recovers nothing, or fusion recovers genuinely weak events while losing an
equal number of strong ones. Those have opposite engineering implications, and no
prior phase could tell them apart.

Phase 7 asks two questions the earlier phases structurally could not:

1. **Weak-signal recovery.** Of the malicious events fusion detects, how many were
   actually weak under the raw detector — and how many weak events does it recover?
2. **Multi-campaign attribution.** Every scenario to date contains exactly ONE
   campaign, so fragmentation, campaign merging and cross-campaign contamination
   were unmeasurable. Does fusion help when two campaigns run in one network?

---

## 2. Absolute constraints honoured

| Constraint | How it is enforced |
|---|---|
| No new AI | No model is defined, trained or loaded. The scorer is Phase 5's frozen operator. |
| `baseline_v1.yaml` immutable | `test_baseline_v1_contract_is_byte_identical` diffs it against the Phase 6 tag. |
| UEBA / TAU / PR_ALPHA / assembly untouched | `test_phases_0_to_6_are_untouched` rejects any non-addition to protected paths. |
| No selection on test labels | `test_selection_never_consults_ground_truth_labels` AST-checks that `select_events` and `mask_events` never receive a label argument. |
| No fabricated entities or relations | Events are copied verbatim; the only mutations are a declared timestamp offset and a ground-truth-side `campaign_id`. Four gates assert this. |
| Declare before evaluating | `phase7_selection_manifest.json` is written by a separate `declare` command, run before any evaluation. |

---

## 3. What was declared, before any test evaluation

`experiments/phase7/phase7_selection_manifest.json`, written at revision `2e21e51`:

- **Operator**: `F5b_symmetric_degree`, *frozen by Phase 5*. Phase 7 selects nothing.
  A gate asserts `FROZEN_OPERATOR` is assigned exactly once and that no ranking
  primitive (`argmax`, `best_operator`, …) appears in the script.
- **Weak-signal buckets**: nine raw-UEBA percentile bands, module constants in
  `packages/research/weak_signal/analysis.py`.
- **Weak definitions**: three, all reported — `< p99`, `< p95`, `< p90`.
- **Coverage targets**: 0.5, 0.7, 0.8, 0.9.
- **Masking**: fractions 0.05/0.10/0.25/0.50 × seeds 42/1/7/13/2024, uniform over
  ALL events, label-independent.
- **Topology controls**: real, random rewire, degree-preserving rewire.
- **Compositions**: four, described in §6.

### The circularity trap, and how it is avoided

"Weak signal" must **not** mean "an event fusion happens to detect" — that makes the
hypothesis unfalsifiable. Every bucket here is defined purely on the **raw UEBA
anomaly percentile**, computed before any operator is applied, with edges fixed as
module constants. `test_buckets_depend_only_on_raw_anomaly` asserts bucket assignment
is invariant under any monotone rescaling of the raw score and cannot see the fused
score at all.

---

## 4. EXPERIMENT 1 — Does fusion recover weak signals?

Both arms receive an **identical alert budget** (percentile-calibrated scores at
`TAU = 0.90` ⇒ top 10%), so every recovery must be paid for by a displacement.

### TABLE 1 (abridged) — recovery by raw UEBA percentile

| scenario | raw bucket | malicious | det. no-fusion | det. fusion | **recovered** | **lost** |
|---|---|---|---|---|---|---|
| s1 | top_1pct | 12 | 12 | 12 | 0 | 0 |
| s1 | 1_5pct | 1 | 1 | 1 | 0 | 0 |
| s1 | all others | 0 | 0 | 0 | **0** | **0** |
| s2 | top_1pct | 45 | 45 | 45 | 0 | 0 |
| s2 | all others | 0 | 0 | 0 | **0** | **0** |
| ot | top_1pct | 6 | 6 | 6 | 0 | 0 |
| ot | 1_5pct | 13 | 13 | 11 | 0 | **2** |
| ot | 5_10pct | 3 | 3 | 2 | 0 | **1** |
| ot | 10_25pct | 2 | 0 | 0 | 0 | 0 |
| ot | 25_50pct | 4 | 0 | 0 | 0 | 0 |
| ot | 50_75pct | 2 | 0 | 0 | 0 | 0 |

**Fusion recovers zero weak-signal malicious events in every scenario, under all
three declared definitions of "weak".**

The OT rows are the sharpest form of the result. OT is the one domain where genuinely
weak malicious events exist — **8 of 30** malicious events sit below the raw 90th
percentile. Fusion recovers **none** of them, and simultaneously *loses* three events
it would otherwise have caught. The weak-signal hypothesis is not merely unsupported;
in the only domain where it could have been tested, the effect runs backwards.

In s1 and s2 the question is close to vacuous: every malicious event is already in
the top 5% (s1) or top 1% (s2) of the raw detector. There was no weak signal to
recover. This is itself a finding — it says the *scenarios*, not the fusion operator,
are what made earlier "fusion helps" claims possible to state.

### TABLE 2 — what fusion actually moves

| scenario | malicious gained | malicious lost | benign gained | benign lost | net malicious |
|---|---|---|---|---|---|
| s1 | 0 | 0 | 78 | 78 | **0** |
| s2 | 0 | 0 | 244 | 244 | **0** |
| ot | 0 | 3 | 29 | 26 | **−3** |

At a fixed budget, fusion in s1 and s2 is a **pure permutation of false positives**:
it swaps 78 and 244 benign events in and out respectively while touching no malicious
event at all. That is churn, not detection.

### TABLE 4 / TABLE 3 — cost at matched coverage

Comparing detectors at a shared threshold is weaker than asking what each costs to
reach the *same* malicious coverage.

| scenario | coverage | no-fusion reviewed | fusion reviewed | Δ events | verdict |
|---|---|---|---|---|---|
| s1 | 0.5 | 7 | 17 | +10 | no-fusion cheaper |
| s1 | 0.8 | 15 | 48 | +33 | no-fusion cheaper |
| s1 | 0.9 | 20 | 51 | +31 | no-fusion cheaper |
| s2 | 0.5 | 30 | 30 | 0 | equal |
| s2 | 0.8 | 43 | 59 | +16 | no-fusion cheaper |
| s2 | 0.9 | 60 | 101 | +41 | no-fusion cheaper |
| ot | 0.5 | 28 | 38 | +10 | no-fusion cheaper |
| ot | 0.8 | 210 | 254 | +44 | no-fusion cheaper |
| **ot** | **0.9** | **603** | **406** | **−197** | **fusion cheaper** |

`fp_per_extra_tp` is `n/a` at every operating point, because **Δ true positives is
zero everywhere** — fusion never buys an extra true positive at any coverage target
in any scenario. It only changes how many false positives are reviewed alongside.

**The single honest win for fusion in this entire phase** is OT at 90% coverage:
406 events reviewed instead of 603, a 33% workload reduction in the deep tail. This
is consistent with Phase 3/4 (topology is semantic in OT only) and is the one result
that argues for keeping a graph term anywhere in PRAHARÍ.

---

## 5. Composition validity — measured, not assumed

Composing two scenarios is only legitimate if they inhabit the same network.
Measured, not assumed:

- `scenario2.yaml` is a strict **superset** of `scenario.yaml` — same CIDR
  (`10.10.0.0/16`), same domain (`exams.gov.local`), identical host IPs. It is
  therefore a valid host map for both.
- Measured malicious-entity overlap:

| campaign | users | hosts |
|---|---|---|
| s1 (APT) | `admin.it`, `exam.clerk` | `DB-EXAMS`, `DC01`, `WS03` |
| s2 (insider) | `data.analyst` | `DB-EXAMS`, `FILESVR`, `WS05` |
| **shared** | **none** | **`DB-EXAMS`** |

`DB-EXAMS` is a `KEY_KIND` merge entity, which is what makes "shared host, no shared
user" constructible for free.

### Declared UNAVAILABLE — reported, never fabricated

**`MULTI_CAMPAIGN_SHARED_USER_NOT_HOST`** — no pair of available campaigns shares a
user. The attack identities are module constants (`INSIDER = "data.analyst"`,
`INSIDER_WS = "WS05"`). Constructing this case would require modifying the generator
or rewriting `actor.user` on real events. Both are forbidden. Not built.

**`MULTI_CAMPAIGN_OT_UNAVAILABLE`** — the OT generator emits one fixed campaign and
exposes no second template. Composing two OT runs would duplicate the identical
attack on the identical entities: a replay, not two campaigns. Not built.

---

## 6. EXPERIMENT 2 — Multi-campaign attribution

Four compositions, all built from the existing generators with events copied verbatim:

| id | campaigns | shared entities | offset |
|---|---|---|---|
| MC1 | s2 seed 77 + s2 seed 4242 | user **and** host | 45 days |
| MC2 | s2 seed 77 + s2 seed 4242 | user **and** host | 0 (overlapping) |
| MC3 | s1 + s2 | host only (`DB-EXAMS`) | 0 (overlapping) |
| MC4 | s1 + s2 | host only (`DB-EXAMS`) | 45 days |

### TABLE 5 / 6 — quality and separation

| composition | arm | inc | coverage | purity | contam | merged | separation |
|---|---|---|---|---|---|---|---|
| MC1 | no-fusion | 8 | 1.000 | 0.354 | 164 | 1 | 0.000 |
| MC1 | fusion | 8 | 1.000 | 0.385 | 144 | 1 | 0.000 |
| MC2 | no-fusion | 8 | 1.000 | 0.359 | 161 | 1 | 0.000 |
| MC2 | fusion | 8 | 1.000 | 0.350 | 167 | 1 | 0.000 |
| MC3 | no-fusion | 8 | 1.000 | 0.250 | 159 | 1 | 0.000 |
| MC3 | fusion | 8 | 1.000 | 0.216 | 192 | 1 | 0.000 |
| MC4 | no-fusion | 9 | 1.000 | 0.387 | 84 | 1 | 0.000 |
| MC4 | **fusion** | 10 | **0.983** | **1.000** | 109 | **0** | **1.000** |

Both arms recover **100% of both campaigns' events** in seven of eight runs. Campaign
recall is not where these two arms differ. What differs is contamination and merging,
and fusion is better on exactly one composition (MC4) and worse on two (MC2, MC3).

### A declared expectation that was falsified

MC1's declared rationale predicted the 45-day offset would exceed the 30-day
`CAMPAIGN_WINDOW` and keep the campaigns apart. **It did not.** Each campaign spans
~19 days, so a 45-day *start* offset leaves only ~26 days of clear air between the
nearest components — inside the window. The rationale was wrong about the geometry,
and MC1 does not in fact test "outside the merge window". MC4 does, and is the
composition that carries that part of the result. This is recorded rather than
quietly re-labelled.

---

## 7. TABLE 12 — *why* campaigns merged (mechanism, not outcome)

`assemble()` merges in two stages: (1) connected components of the similarity graph
over selected events — **no temporal constraint applies inside a component**; (2) a
meta-graph joining components that share a host/extip **and** fall within
`CAMPAIGN_WINDOW`. Stage 2 is a connected-component operation, so a *chain* of
components can join two campaigns no single pair would.

| composition | mechanism | consequence |
|---|---|---|
| MC1 | chained via the campaigns' own components | every hop satisfied the window; the campaigns are effectively in merge range |
| MC2 | **stage-1 mixed** (4 components hold both campaigns) | the window is never consulted; no temporal separation could split them |
| MC3 | **stage-1 mixed** (2–3 components hold both) | same — the shared host puts both campaigns in one similarity component |
| MC4 (no-fusion) | **bridged by a benign-only component of ONE event** | a single false positive merged two campaigns 36 days apart |
| MC4 (fusion) | no merge | fusion simply did not select that one bridging event |

Two consequences worth stating plainly:

1. **`CAMPAIGN_WINDOW` is architecturally bypassable.** It is only consulted at stage
   2, and stage 1 can already have merged the campaigns. In MC2 and MC3 the window is
   dead code with respect to the outcome.
2. **One benign false positive is enough to merge two campaigns.** In MC4 the bridge
   was a single-event component sharing `DB-EXAMS` and sitting within 30 days of both
   campaigns. Fusion's apparent "campaign separation win" in MC4 is *not* topological
   insight — it is the luck of which false positive landed in the budget.

---

## 8. TABLE 10 — topology controls: does the real graph earn its place?

Same operator, same budget; only the graph is corrupted.

| composition | topology | coverage | purity | merged | contam |
|---|---|---|---|---|---|
| MC1 | real | 1.000 | 0.385 | 1 | 144 |
| MC1 | random | 1.000 | 0.363 | 1 | 158 |
| MC1 | **degree-preserving** | 1.000 | **0.638** | 1 | **51** |
| MC2 | real | 1.000 | 0.350 | 1 | 167 |
| MC2 | **degree-preserving** | 1.000 | **0.570** | 1 | **68** |
| MC3 | real | 1.000 | 0.216 | 1 | 192 |
| MC3 | **degree-preserving** | 1.000 | **0.438** | 1 | **68** |
| MC4 | real | **0.983** | 1.000 | 0 | 109 |
| MC4 | **degree-preserving** | **1.000** | 1.000 | 0 | **50** |

**A degree-preserving rewire of the graph beats the real graph on all four
compositions.** On MC1–MC3 it roughly doubles purity while cutting contamination by
60–65%. On MC4 it matches fusion's campaign separation *and* recovers the event
fusion lost *and* halves contamination.

The real topology does not carry campaign semantics that the operator can exploit.
What the operator responds to is the **degree sequence** — how connected an event is —
not *who* it is connected to. This is the same conclusion Phases 3 and 4 reached by
different routes, now reproduced on multi-campaign streams.

---

## 9. TABLE 9 — partial observation

Uniform, label-independent masking; 5 seeds per cell.

| composition | mask | arm | coverage | merged |
|---|---|---|---|---|
| MC1 | 0.10 | no-fusion | 0.909 ± 0.033 | 1.0 |
| MC1 | 0.10 | fusion | 0.909 ± 0.033 | 1.0 |
| MC1 | 0.50 | no-fusion | 0.520 ± 0.016 | 1.0 |
| MC1 | 0.50 | fusion | 0.520 ± 0.016 | 1.0 |
| MC2 | 0.50 | both | 0.489 ± 0.058 | 1.0 |
| MC3 | 0.50 | both | 0.493 ± 0.083 | 1.0 |
| MC4 | 0.10 | no-fusion | 0.910 ± 0.043 | 0.6 |
| MC4 | 0.10 | fusion | **0.893** ± 0.043 | **0.0** |
| MC4 | 0.50 | no-fusion | 0.497 ± 0.050 | 0.6 |
| MC4 | 0.50 | fusion | **0.483** ± 0.046 | **0.0** |

On MC1–MC3 the two arms degrade **identically to three decimal places, mean and
standard deviation** — the direct consequence of Experiment 1's finding that the two
arms detect the same malicious set. Coverage tracks the visible fraction almost
exactly (≈0.91 at 10% masked, ≈0.50 at 50% masked), which is what a detector with no
weak-signal recovery must do: a hidden malicious event is simply lost, because no
neighbour lifts it back.

**Fusion provides no robustness to partial observation.** On MC4 it is consistently
*slightly worse* on coverage at every masking level, while holding its campaign
separation.

---

## 10. Assembly-only regression — does Phase 6's result survive?

Phase 6 proved fusion has no incident-assembly channel on single-campaign scenarios.
That test is re-run here properly: the event set is held **fixed**, and assembly is
given each arm's **real** score column, monotonically rescaled so both still select
exactly that set at TAU.

| composition | rank correlation between arms' columns | distinct incident signatures |
|---|---|---|
| MC1 | 0.950 | **1** |
| MC2 | 0.945 | **1** |
| MC3 | 0.950 | **1** |
| MC4 | 0.953 | **1** |

The two columns order events materially differently, and the incidents are
byte-identical. **Phase 6's conclusion generalises to multi-campaign streams**:
`assemble()` reads `fused_score` at exactly one line — the TAU threshold — so fusion's
only channel into incidents is *which* events are selected, never *how strongly*.

---

## 11. Required conclusions

1. **Does fusion recover weak signals?** No. Zero recovered in all three scenarios
   under all three declared definitions.
2. **Are there weak signals to recover?** Only in OT (8 of 30 malicious below raw
   p90). In s1/s2 every malicious event is already in the top 1–5%.
3. **Does fusion lose strong signals?** Yes, in OT: 3 malicious events lost, net −3.
4. **What does fusion move at a fixed budget?** Benign events only, in s1 and s2 —
   78 and 244 swapped in and out with zero malicious change. Churn, not detection.
5. **Does fusion ever buy a true positive?** No. Δ TP = 0 at every coverage target in
   every scenario.
6. **Is fusion ever cheaper?** Once: OT at 90% coverage, 406 vs 603 events reviewed
   (−33%). This is the only result in the phase that favours fusion.
7. **Does fusion improve multi-campaign coverage?** No. Both arms recover 100% of both
   campaigns in seven of eight runs; fusion loses one event in the eighth.
8. **Does fusion improve campaign separation?** On one composition of four (MC4), and
   the mechanism is not topological — see 9.
9. **Why did MC4 separate?** A single benign false positive bridged the campaigns in
   the no-fusion arm; fusion happened not to select it. A one-event accident.
10. **Does the real graph earn its place?** No. A degree-preserving rewire beats it on
    all four compositions — roughly double purity, 60–65% less contamination.
11. **Does fusion help under partial observation?** No. Identical degradation on
    MC1–MC3; slightly worse on MC4.
12. **Does fusion have an incident-assembly channel?** No, confirmed on multi-campaign
    streams with genuinely differing score columns (rank corr ≈0.95, identical output).
13. **Is `CAMPAIGN_WINDOW` doing its job?** Not reliably. It is bypassed entirely when
    stage-1 similarity components already mix campaigns (MC2, MC3), and defeated by a
    single benign bridging event when it is consulted (MC4).
14. **What could not be tested, and why?** Shared-user-not-host composition (attack
    identities are module constants) and OT multi-campaign (one fixed campaign
    template). Both declared UNAVAILABLE rather than fabricated.

---

## 12. Recommendation

**Keep PRAHARÍ NO-FUSION by default** — Phase 6's recommendation stands, now on
stronger evidence. Phase 7 removes the last argument for fusion that earlier phases
had left untested: it does not recover weak signals, anywhere, under any declared
definition.

Two narrower recommendations follow from the mechanism work, both of which are about
**assembly**, not about scoring:

- **The merge rule deserves attention more than the scorer does.** A single benign
  false positive can merge two campaigns 36 days apart, and `CAMPAIGN_WINDOW` is
  skipped entirely when the similarity graph has already joined them. That is a
  concrete, fixable defect, and it is worth more analyst time than any operator swap
  measured in Phases 4–7.
- **If a graph term is kept anywhere, keep it in OT only** — the 33% deep-tail
  workload reduction is real, reproducible, and the only place topology has paid for
  itself across four phases. Even there, the degree-preserving control warns that what
  is working is the degree sequence, not the identities of the neighbours.

---

## 13. Threats to validity

- **Two campaigns, not many.** Merging behaviour with 3+ concurrent campaigns is
  unmeasured.
- **Synthetic generators.** Both campaigns come from PRAHARÍ's own generators; real
  overlapping campaigns may share entities in ways these do not.
- **One shared-entity relationship.** Only "shared host, no shared user" and "shared
  user and host" were constructible. The shared-user-only case is UNAVAILABLE.
- **MC1's declared rationale was falsified** (§6), so of the four compositions only
  MC4 genuinely tests merging outside the campaign window.
- **Masking is uniform.** Real observability gaps are structured (a sensor dies, a
  subnet goes dark), not i.i.d. per event. A uniform mask is the conservative,
  label-independent choice, not a realistic one.
- **OT could not be composed**, so the one domain where fusion shows a benefit is also
  the one domain where multi-campaign behaviour is untested.

---

## 14. Artifacts

| path | contents |
|---|---|
| `experiments/phase7/phase7_selection_manifest.json` | every choice, declared pre-evaluation |
| `experiments/phase7/weak_signal.json` | TABLES 1–4 |
| `experiments/phase7/compositions.json` | composition provenance + SHA-256 of every composed stream |
| `experiments/phase7/multicampaign.json` | TABLES 5–8, 10 |
| `experiments/phase7/masking.json` | TABLE 9 |
| `experiments/phase7/merge_forensics.json` | TABLE 12 |
| `experiments/phase7/runs/*.json` | one record per arm × topology, with event-set hash |

## 15. Code

| path | role |
|---|---|
| `packages/research/weak_signal/analysis.py` | buckets, recovery, gain/loss, matched coverage, marginal cost |
| `packages/research/multicampaign/compose.py` | composition, campaign metrics, masking |
| `packages/research/multicampaign/merge_forensics.py` | two-stage merge reconstruction |
| `scripts/phase7_experiment.py` | `declare` · `weak` · `compose` · `multi` · `mask` · `forensics` |
| `scripts/phase7_report.py` | TABLES 1–12 |
| `tests/test_phase7_{weak_signal,multicampaign,integrity}.py` | 32 gates |

## 16. Reproduction

```bash
make phase7-declare     # MUST run first — writes the selection manifest
make phase7-weak        # EXPERIMENT 1
make phase7-compose     # build multi-campaign scenarios
make phase7-multi       # EXPERIMENT 2
make phase7-mask        # partial observation
make phase7-forensics   # merge mechanism
make phase7-report      # TABLES 1-12
make freeze-baseline    # 28 matched, 0 drifted, 0 blocked
```

## 17. Verification status

| check | result |
|---|---|
| full test suite | **208 passed** |
| Phase 7 gates | **32 passed** |
| `freeze-baseline` | **28 matched, 0 drifted, 0 blocked** |
| `baseline_v1.yaml` | byte-identical to Phase 6 |
| Phases 0–6 files | additions only, no modifications |
| new AI added | none |
