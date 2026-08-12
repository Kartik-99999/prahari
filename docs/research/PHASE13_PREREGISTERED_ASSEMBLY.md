# SENTINEL Phase 13 — Pre-Registered Assembly Falsification

**Branch** `sentinel-phase13-preregistered-assembly` (from `sentinel-phase12-incident-corpus` @ `0dcdd88`)
**Status** complete · **53 new tests** · `make freeze-baseline` = **28 matched, 0 drifted, 0 blocked**
**Claim level: `TIER_0_CONTROLLED` — every result below. No exception.**

> **This is not external validation and establishes no generalization.** The corpus is
> synthetic; `assert_not_overclaimed()` raises if any result here is described otherwise,
> and a test exercises that.

---

## 1. Pre-registration integrity (TABLE 1)

`experiments/phase13_preregistration.yaml`
`sha256 983d85f179cc3c76a2cd046023b4673282bd872242de670c00af587eec2cdfcc` — **verified
against the Phase 12 lock before the experiment ran, and unmodified**. The runner raises
`PreregistrationMismatch` and refuses to execute on any mismatch; a test proves that
refusal fires. No hypothesis, metric, arm or rule was changed.

## 2. Corpus (TABLE 2)

All **25** declared Phase 12 scenarios, rendered deterministically and hash-verified.
No scenario was added.

## 3. Arms (TABLE 3)

| arm | OP1 | OP4 contract | OP3 guard |
|---|---|---|---|
| **A_current** | current | unbounded transitive closure | no |
| **B_c1** | current | C1 MAX_SPAN | no |
| **C_c1_actor_infra** | E-ACTOR-INFRA | C1 MAX_SPAN | yes |

**The entire corpus is the selected event set for every arm.** The corpus has no anomaly
scores, and inventing them would put a detector inside an assembly experiment. Making
detector output *constant* rather than merely identical is the strongest form of H5's
condition: every observed difference is attributable to assembly alone.

## 4. Production-path isolation (TABLE 4)

- Input fingerprints (event ids, timestamps, entities, actors) **identical across all
  arms in all 25 scenarios**.
- `build_inputs()` takes a `Corpus` and nothing else; the harness never imports
  `GroundTruth`; no assembly entry point accepts a ground-truth parameter.
- **Poisoned-label injection**: campaign labels were deliberately attached to event
  objects. The assembly inputs contain no trace of them, and the resulting incidents are
  **byte-identical to the clean run**. The test asserts the poison was actually applied
  first, so a no-op could not pass silently.

---

## 5. Structural results (TABLES 5–8)

Aggregated over 25 scenarios:

| arm | incidents | temporal violations | mixed incidents | contamination | mean recall | events reviewed |
|---|---|---|---|---|---|---|
| **A_current** | 33 | **2** | **12** | 1 | 0.9600 | 113 |
| **B_c1** | 35 | **0** | 12 | 1 | 0.9520 | 112 |
| **C_c1_actor_infra** | **43** | **0** | **4** | **0** | **0.9387** | 102 |

## 6. Temporal integrity (TABLE 9)

**C1 eliminates every violation: 2 → 0, and no incident under either C1 arm exceeds
MAX_SPAN in any scenario** — asserted as a test across all 25, not merely observed.
Boundary behaviour verified exactly: `< MAX_SPAN` merges, `= MAX_SPAN` merges
(inclusive), `> MAX_SPAN` refuses.

## 7. Campaign integrity (TABLES 10–13)

Mixed incidents fall **12 → 4** under arm C; cross-campaign contamination **1 → 0**.

The clearest case is `S25_multi_campaign_shared_infra` — three campaigns with disjoint
actors on one shared server: A and B produce **1 mixed incident**, C produces **3 pure
incidents**. `S05_shared_host_disjoint_actors` (the MC3 defect) is likewise separated by
C alone.

`S24_shared_host_and_user` stays mixed under **every** arm, correctly: its campaigns are
entity-identical, and a test asserts no label-free rule separates them.

## 8. Purity (TABLE 14)

Phase 10 found median purity could remain 0 on PRAHARÍ's own scenarios. On this corpus
purity is high, because the corpus is small and mostly malicious by construction —
**that difference is a property of the generated corpus, not evidence that the
assembler improved.** It is recorded so the two are not confused.

## 9–10. Workload and coverage frontier (TABLES 15–16)

Arm C reviews **fewer events** (102 vs 113) across **more incidents** (43 vs 33): the
same trade Phase 10 measured, reproduced under controlled ground truth.

## 11. Pareto analysis (TABLE 17)

| arm | DOMINATED in | NON-DOMINATED in |
|---|---|---|
| A_current | 1 | 24 |
| B_c1 | 2 | 23 |
| **C_c1_actor_infra** | **8** | 17 |

**Arm C is dominated in 8 of 25 scenarios — more often than either other arm.** Its
contamination gains are real, and so is the fact that on a third of the corpus another
arm is at least as good on every declared axis and better on one. No winner is
manufactured.

## 12. Mutation testing (TABLE 18) — 0 missed

| mutation | verdict |
|---|---|
| module names `campaign_id` | **CAUGHT** (`LabelLeakage`) |
| timestamp replaced with an integer | **CAUGHT** (`SchemaViolation`) |
| duplicate `event_id` | **CAUGHT** (`SchemaViolation`) |
| placeholder actor carrying a value | **CAUGHT** (`SchemaViolation`) |
| campaign label injected into events | CLEAN — inputs unaffected |
| merge exceeding MAX_SPAN | CLEAN — C1 refused |
| rendering drift | CLEAN — hashes matched |

Four guards demonstrably fire on deliberately corrupted input; three verified correct
behaviour. A guard that never fails proves nothing, so both kinds are reported.

## 13. Reproducibility

Deterministic reruns produce identical incident signatures for every arm. **Input-order
invariance verified over 5 permutations × 3 scenarios × 3 arms.** No stochastic component
exists in this experiment, so the pre-registered seeds are `NOT_APPLICABLE` — reported
rather than simulated.

---

## 14. Hypothesis outcomes (TABLE 19)

| id | statement | outcome |
|---|---|---|
| **H1** | C1 reduces invalid transitive incident spans | **SUPPORTED** (2 → 0) |
| **H2** | C1 does not materially reduce campaign recall | **SUPPORTED** (Δ −0.008, threshold 0.02) |
| **H3** | E-ACTOR-INFRA reduces cross-campaign contamination | **SUPPORTED** (mixed 12 → 4, contamination 1 → 0) |
| **H4** | E-ACTOR-INFRA may increase incident count | **OBSERVED INCREASE** (33 → 43); declared permissible, not a failure |
| **H5** | detector and assembly contributions independently measurable | **SUPPORTED** (inputs identical in all 25) |
| **H6** | a fixed percentile operating point does not guarantee stable FPR | **NOT_APPLICABLE** |

**H6 is `NOT_APPLICABLE`, deliberately.** This corpus carries no anomaly scores and no
operating point is applied. **Phase 11's real-world refutation of calibration transfer
stands and is not revisited**; a test asserts this phase does not overwrite it.

---

## 15. Negative findings

**1. C1 costs campaign recall on a legitimately long campaign.** The entire recall loss
under arm B is one scenario: `S10_long_campaign` (1.000 → 0.800), an 80-day campaign that
MAX_SPAN necessarily splits. This is a **declared design consequence** of a duration
bound, not a defect — but it is a real cost and it is localised precisely.

**2. E-ACTOR-INFRA splits a single campaign that has two actors — a NEW finding.**
`S16_actor_conflict` is one campaign whose events carry two different principals on a
shared host: recall 1.000 → **0.667** under arm C only. **The rule cannot distinguish
"one campaign with two compromised accounts" from "two campaigns sharing a server."**
That ambiguity is inherent to an actor-based rule, was not anticipated by any
pre-registered hypothesis, and is exactly the kind of defect a systematically generated
adversarial corpus exists to expose (**OUTCOME E**).

Under a lateral-movement or credential-theft scenario — where one campaign *does*
traverse multiple accounts — this cost would appear more often than on this corpus.

**3. Arm C is dominated more often than the arms it was meant to improve on** (8 of 25
vs 1 and 2).

---

## 16. Limitations

- **TIER 0 only.** Synthetic, deterministic, small (2–10 events per scenario). Nothing
  here speaks to real-world behaviour.
- **The corpus was authored by the same project as the assembler.** It encodes the
  defects Phases 7–10 already knew about, so success on it is partly a re-derivation.
  `S16` is the counter-example — it surfaced something unknown.
- **High purity is a corpus property**, not an assembler improvement (§8).
- **No detector, no scores, no operating point** — H6 could not be tested here.
- **No statistical inference.** Arms are deterministic on identical inputs, so
  differences are exact; the pre-registration bars inventing a test, and none is reported.

---

## 17. Claim matrix after Phase 13 (TABLE 20)

| claim | status |
|---|---|
| C1 reduces temporal violations | **SUPPORTED (TIER 0 CONTROLLED)** |
| C1 preserves campaign recall | **SUPPORTED (TIER 0 CONTROLLED)** — with the S10 cost recorded |
| E-ACTOR-INFRA reduces contamination | **SUPPORTED (TIER 0 CONTROLLED)** |
| E-ACTOR-INFRA increases incident count | **OBSERVED (TIER 0 CONTROLLED)** |
| Detector generalization | SUPPORTED (Phase 11, TIER 1) — unchanged |
| Calibration transfer | **REFUTED** (Phase 11) — unchanged |
| C1 generalization | **UNVERIFIED** — TIER 0 evidence cannot change this |
| E-ACTOR-INFRA generalization | **UNVERIFIED** — TIER 0 evidence cannot change this |
| OT topology generalization | UNVERIFIED |
| Fusion / Temporal DL / GNN | REFUTED |
| Incident assembly generalization | **BLOCKED** |
| **Baseline-v2** | **NOT_JUSTIFIED** |

**Phase 13 does not change the baseline-v2 decision.** Every hypothesis but H6 was
supported, and that still establishes only *controlled validation*. Promotion requires
the incident-response corpus Phase 12 specified and an independent validation on it.
A test asserts `baseline_v2 = NOT_JUSTIFIED` still holds.

---

## 18. Remaining blockers

Unchanged from Phase 12, and none is addressed by TIER 0 evidence:

1. **`PUBLIC_INCIDENT_CORPUS_UNAVAILABLE`** — 19 open blockers, dominated by *no actor
   field* and *no campaign labels*. A purple-team or cyber-range capture retaining event
   time, entity structure, authenticated principals and exercise-derived annotation
   remains the one artefact that would unblock assembly validation.
2. **`INDEPENDENT_OT_ASSEMBLY_VALIDATION`** — open.
3. **Calibration** — Phase 11's production blocker; needs a prevalence-aware operating
   point, selectable on development data today.
4. **New from this phase:** the actor-conflict ambiguity in E-ACTOR-INFRA (§15.2) should
   be characterised on a corpus containing multi-account campaigns before the policy is
   ever enabled by default.

---

## 19. Artifacts and reproduction

| path | contents |
|---|---|
| `experiments/phase13/results.json` | TABLES 2, 5–17, 19 |
| `experiments/phase13/mutations.json` | TABLE 18 |
| `packages/research/evaluation/harness.py` | corpus → frozen assembler bridge, poison helper |
| `packages/research/evaluation/measures.py` | the pre-registered measurements |
| `scripts/phase13_{experiment,report}.py` | runners, TABLES 1–20 |
| `tests/test_phase13_preregistered.py` | 53 gates |

```bash
make phase13-verify    # preregistration + corpus hashes
make phase13-run       # the pre-registered experiment
make phase13-mutate    # prove the gates catch corruption
make phase13-report    # TABLES 1-20
make freeze-baseline   # 28 matched, 0 drifted, 0 blocked
```

## 20. Verification status

| check | result |
|---|---|
| Phase 13 gates | **53 passed** |
| pre-registration | **verified, unmodified** |
| all 25 scenarios × 3 arms | **executed** |
| input equality across arms | **identical in all 25** |
| C1 temporal violations | **0 in every scenario** |
| mutations missed | **0** |
| `freeze-baseline` | **28 matched, 0 drifted, 0 blocked** |
| `baseline_v1.yaml` | untouched |
| `services/`, `packages/datasets/`, the pre-registration | **unmodified** |
| claim level | **TIER_0_CONTROLLED throughout** |
