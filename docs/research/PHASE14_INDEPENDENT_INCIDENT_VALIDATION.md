# SENTINEL Phase 14 — Independent Incident-Response Validation

**Branch** `sentinel-phase14-independent-incident-validation` (from `sentinel-phase13-preregistered-assembly` @ `80076cf`)
**Status** complete · **57 new tests** · `make freeze-baseline` = **28 matched, 0 drifted, 0 blocked**

**External track: `INDEPENDENT_INCIDENT_VALIDATION_UNAVAILABLE`.**
**Population track: `TIER_0_CONTROLLED`** — characterisation of a known risk, never
external validation.

Plan: [`PHASE14_PLAN.md`](PHASE14_PLAN.md).

---

## 1. The external result

No candidate corpus reached `ASSEMBLY_EVALUATION_READY` **and** independence.

| dataset | verification | independent | TRACK 1 (C1) | TRACK 2 (E-ACTOR-INFRA) |
|---|---|---|---|---|
| cicids2017.ddos / .portscan | ACQUIRED | yes | BLOCKED — no timestamps, entities, campaigns | BLOCKED |
| ton_iot.network | ACQUIRED | yes | BLOCKED — no timestamps, campaigns | BLOCKED |
| hai.21_03 | ACQUIRED | yes | BLOCKED — no entities, campaigns | BLOCKED |
| **phase12.synthetic_ir** | ACQUIRED | **NO** | READY | READY |
| purple-team / cyber-range / operational IR | **DOCUMENTED_NOT_ACQUIRED** | — | BLOCKED | BLOCKED |

The one corpus that satisfies both tracks is **PRAHARÍ's own**, so it cannot serve as
independent validation — the same orthogonal split Phase 12 found, now expressed per
track.

### On the unacquired candidates

Three classes of corpus that *would* unblock this phase are recorded as
`DOCUMENTED_NOT_ACQUIRED`. **This environment has no acquisition path, so those entries
describe what such corpora would need to contain — they are research leads, not
measurements.** The gate refuses them regardless of how good their documented
capabilities look, and a test asserts a `DOCUMENTED_NOT_ACQUIRED` candidate stays
`BLOCKED` even with every capability marked AVAILABLE. Recording a dataset's existence
must never become evidence that it was evaluated.

**Failure classes:** F4 (campaign boundary), F5 (schema/entity), **F8 (actor
ambiguity)** on all four acquired real datasets; F9 (provenance/independence) on the
synthetic corpus and every unacquired lead.

---

## 2. What this phase could still do rigorously

Phase 13 found each of its two risks in **one scenario**. That establishes a thing *can*
happen, not how often. Three parameterised TIER 0 families turn both into rates.

### TABLE 5 — Family A: campaign duration vs C1

| campaign days | A_current | B_c1 | C | recall (all arms) |
|---|---|---|---|---|
| 4 · 10 · 21 | 1 incident | **1** | 1 | **1.000** |
| 45 | 1 | **2** | 2 | **1.000** |
| 75 | 1 | **2** | 2 | **1.000** |
| 120 | 4 | 4 | 4 | **1.000** |

**C1 costs fragmentation, not recall.** Recall is 1.000 in every bucket. C1 begins
splitting only past 30 days — a **threshold** effect, confirming prediction 2. At 120
days even the *current* assembler splits, because the 40-day stage gaps exceed OP3's
window independently of C1.

#### This corrects Phase 13's interpretation of S10

Phase 13 reported C1 costing recall (1.000 → 0.800) on `S10_long_campaign` and attributed
it to duration. Family A shows that is **not** the mechanism: S10 uses **single-event
stages**, so splitting strands fragments below `MIN_EVENTS = 2` and they are dropped.
Family A uses **paired stages**, which survive the identical split.

> **C1's recall cost is a function of `MIN_EVENTS` stranding, not of duration.**
> Duration is the trigger; `MIN_EVENTS` is the mechanism. A test pins both halves.

### TABLE 6 — Family B: N compromised actors within ONE campaign

| actors | A_current | B_c1 | **C** | ideal | false separations under C |
|---|---|---|---|---|---|
| 1 | 1 | 1 | **1** | 1 | 0 |
| 2 | 1 | 1 | **2** | 1 | **1** |
| 3 | 1 | 1 | **3** | 1 | **2** |
| 4 | 1 | 1 | **4** | 1 | **3** |
| 5 | 1 | 1 | **5** | 1 | **4** |
| 6 | 1 | 1 | **6** | 1 | **5** |

**E-ACTOR-INFRA splits a single campaign into exactly one incident per compromised
account, for every N ≥ 2.** Prediction 3 confirmed. This is not an edge case — it is the
rule's defined behaviour whenever an intrusion moves between accounts, which is what
lateral movement and credential theft *are*.

### TABLE 7 — Family C: M separate campaigns sharing one host

| campaigns | A_current | B_c1 | **C** | ideal | mixed under C |
|---|---|---|---|---|---|
| 2 | 1 (mixed) | 1 (mixed) | **2** | 2 | **0** |
| 3 | 1 (mixed) | 1 (mixed) | **3** | 3 | **0** |
| 4 | 1 (mixed) | 1 (mixed) | **4** | 4 | **0** |
| 5 | 1 (mixed) | 1 (mixed) | **5** | 5 | **0** |

**On the population it was designed for, E-ACTOR-INFRA is exactly right at every M**,
while A and B collapse all M campaigns into one mixed incident. Prediction 4 confirmed.

---

## 3. The finding: the rule is under-specified, not mis-implemented

The adjacency check measures how similar Families B and C actually are:

> At equal actor count, Families B and C have **identical actor/host structure**.
> The only difference is ground-truth campaign membership — **which assembly never
> sees.**

So at N = M the assembler receives indistinguishable input and emits N incidents in both
cases. That is **correct for Family C and wrong for Family B**, and no implementation of
an actor-only rule could do better, because the information needed to separate the two
populations **is not present in the events**.

> **E-ACTOR-INFRA is not buggy. It is under-specified.** Phase 13's `S16` was not an
> anomaly; it was one sample of a systematic behaviour that appears at every N ≥ 2.
> Prediction 5 confirmed.

This is what makes the risk a *design* question rather than a defect to patch: separating
the populations requires evidence PRAHARÍ does not currently collect — an
account-linkage signal (shared session, delegation, credential-reuse chain, or an
authoritative identity graph) that says two accounts are the same intrusion.

---

## 4. Aggregate (TABLES 8–13)

| arm | incidents | mean recall | mixed | contamination | false separations |
|---|---|---|---|---|---|
| A_current | 20 | 1.0000 | 4 | 0 | 3 |
| B_c1 | 24 | 1.0000 | 4 | 0 | 7 |
| **C_c1_actor_infra** | **38** | **1.0000** | **0** | 0 | **17** |

Arm C eliminates every mixed incident **and** commits the most false separations. No
single utility score is constructed; the tradeoff is preserved.

---

## 5. Independent OT (TABLE 15)

`hai.21_03` is a genuine independent OT HIL capture. **TRACK 1 is BLOCKED** — no entities
and no campaign labels — so it cannot validate C1 either.

Phase 11's **detector** evidence on this capture stands and remains **separate**:
ROC-AUC 0.871 · PR-AUC 0.346 · baseline PR 0.020 · recall 0.653.
**`INDEPENDENT_OT_ASSEMBLY_VALIDATION` remains an OPEN REQUIREMENT.**

---

## 6. Required questions

1. **Did C1 generalize to independent incident data?** **UNAVAILABLE** — no corpus.
2. **Does C1 incorrectly split long legitimate campaigns?** Yes, past 30 days — but as
   *fragmentation*, with recall preserved.
3. **How often?** Every campaign exceeding MAX_SPAN. Recall is lost **only** when a
   fragment falls below `MIN_EVENTS`.
4. **Does E-ACTOR-INFRA reduce cross-campaign contamination?** **Yes** — mixed incidents
   to 0 at every M tested (TIER 0).
5. **How often does it split multi-actor campaigns?** **Always, for every N ≥ 2** — one
   incident per account.
6. **Is the Phase 13 actor ambiguity real?** **Yes, and systematic**, not an edge case.
7. **Does workload improve?** No: arm C emits the most incidents (38 vs 20).
8. **Does any arm dominate?** No. C wins contamination, loses false separation.
9. **Does independent OT validate assembly?** **No — TRACK 1 BLOCKED.**
10. **Which failures are detector failures?** None here; this phase touches no detector.
11. **Which are assembly failures?** F8 actor ambiguity — and it is a *specification*
    failure, not an implementation one.
12. **Which claims remain blocked?** Incident assembly generalization; independent OT
    assembly.
13. **Is baseline-v2 justified?** **No.**

---

## 7. Updated claim matrix (TABLE 16)

| claim | status | note |
|---|---|---|
| Detector generalization | SUPPORTED | unchanged (Phase 11) |
| Calibration transfer | REFUTED | unchanged (Phase 11) |
| C1 generalization | **UNVERIFIED** | TIER 0 evidence cannot change this |
| E-ACTOR-INFRA generalization | **UNVERIFIED** | same |
| **E-ACTOR-INFRA multi-actor safety** | **REFUTED (TIER 0 CONTROLLED)** | false-separates every N ≥ 2 campaign |
| **E-ACTOR-INFRA shared-infra benefit** | **SUPPORTED (TIER 0 CONTROLLED)** | 0 mixed incidents at every M |
| OT topology generalization | UNVERIFIED | unchanged |
| Fusion / Temporal DL / GNN | REFUTED | unchanged |
| Incident assembly generalization | **BLOCKED** | `INDEPENDENT_INCIDENT_VALIDATION_UNAVAILABLE` |
| **Baseline-v2** | **NOT_JUSTIFIED** | unchanged |

`UNAVAILABLE` was never converted to `FAIL`; `BLOCKED` was never converted to `PASS`.
Tests assert both directions.

---

## 8. Recommendation

- **E-ACTOR-INFRA must stay OFF by default**, and should be considered **conditional on
  authoritative account-linkage evidence** — not merely on actor identity being present.
  Turning it on in an environment where intrusions traverse accounts converts one
  incident into one-per-account, systematically.
- **C1 remains the stronger candidate.** Its only measured cost is fragmentation, and its
  recall cost is attributable to `MIN_EVENTS` stranding — a separate, addressable
  parameter this phase did not touch.
- **Neither may be promoted.** Both stay `UNVERIFIED` externally.

---

## 9. Remaining blockers

1. `INDEPENDENT_INCIDENT_VALIDATION_UNAVAILABLE` — a purple-team or cyber-range capture
   with timestamps, entities, authoritative principals and campaign annotation remains
   the unblocking artefact.
2. `INDEPENDENT_OT_ASSEMBLY_VALIDATION` — open; HAI lacks entities.
3. **New:** account-linkage evidence is required before E-ACTOR-INFRA can distinguish
   its two populations at all. Without it the ambiguity is not fixable by tuning.
4. `MIN_EVENTS` stranding interacts with C1 and was not characterised here.
5. Calibration (Phase 11) — unchanged production blocker.

---

## 10. Artifacts and verification

| path | contents |
|---|---|
| `experiments/phase14/phase14_selection_manifest.json` | frozen config + hash |
| `experiments/phase14/inventory.json` | TABLES 1–4, 14, 15 |
| `experiments/phase14/populations.json` | TABLES 5–7 + adjacency |
| `experiments/phase14/regression.json` | Phase 13 reproduction |
| `packages/research/external_incident/{gate,populations}.py` | registry, two-track gate, families |
| `scripts/phase14_{experiment,report}.py` | runners, TABLES 1–16 |
| `tests/test_phase14_independent.py` | 57 gates |

| check | result |
|---|---|
| Phase 14 gates | **57 passed** |
| Phase 13 regression | **25 scenarios × 3 arms, 0 signature mismatches** |
| external validation | **UNAVAILABLE** (derived, not asserted) |
| `freeze-baseline` | **28 matched, 0 drifted, 0 blocked** |
| `baseline_v1.yaml`, Phase 13 pre-registration, `services/`, `packages/datasets/` | **unmodified** |
| claim level for all population results | **TIER_0_CONTROLLED** |
