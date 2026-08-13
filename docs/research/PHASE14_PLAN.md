# SENTINEL Phase 14 — Independent Incident-Response Validation: PLAN

**Branch** `sentinel-phase14-independent-incident-validation` (from `sentinel-phase13-preregistered-assembly` @ `80076cf`)
**Written BEFORE implementation.**

No AI, no model, no detector change, no tuning. Additive research infrastructure only.

---

## 1. What Phase 14 is actually being asked

Phase 13 produced two **production-risk hypotheses**, not conclusions:

- **R1 (long campaign):** C1 splits a campaign that legitimately outlives MAX_SPAN.
  Observed once — `S10_long_campaign`, recall 1.000 → 0.800.
- **R2 (actor conflict):** E-ACTOR-INFRA splits **one** campaign that uses **two**
  compromised accounts, because it cannot distinguish that from two campaigns sharing a
  server. Observed once — `S16_actor_conflict`, recall 1.000 → 0.667.

Phase 14 asks whether these survive contact with independent incident-response data.

---

## 2. The acquisition constraint, stated up front

**This environment has no dataset-acquisition capability**, and Phase 12 already
established that nothing in the repository carries actors *and* campaign labels *and*
independent provenance. So the plan must be explicit about what a "candidate inventory"
can honestly contain here.

Every candidate is recorded with a **verification status**:

| status | meaning |
|---|---|
| `ACQUIRED_AND_VERIFIED` | present on disk, schema read, fingerprint locked |
| `DOCUMENTED_NOT_ACQUIRED` | described from public documentation; **schema, licence and capabilities are UNVERIFIED claims about the world, not measurements** |
| `UNREACHABLE` | no reproducible acquisition path from here |

**No `DOCUMENTED_NOT_ACQUIRED` candidate may enter the primary evaluation, contribute a
capability flag treated as fact, or support any claim.** Recording a dataset's existence
is a research lead; it is not evidence. A registry that blurred those two would be worse
than no registry.

**Expected outcome, recorded before running:**
`INDEPENDENT_INCIDENT_VALIDATION_UNAVAILABLE` — which the brief names as a valid result.

---

## 3. Two independent tracks (§F)

A dataset that cannot test E-ACTOR-INFRA may still test C1. The gate is therefore
per-track, and reports **exactly which field is missing**.

| track | requires |
|---|---|
| **TRACK 1 — C1 temporal** | timestamps · campaign ground truth · entities |
| **TRACK 2 — E-ACTOR-INFRA** | TRACK 1 + explicit actor semantics + multi-actor campaigns + shared infrastructure |

Missing actor semantics ⇒ **`UNAVAILABLE`, never `FAIL`** (§B). A capability that does
not exist has not been tested.

---

## 4. What Phase 14 *can* do rigorously

External validation is blocked, but R1 and R2 are currently each supported by **a single
scenario**. That is an anecdote. Phase 14 converts them into **quantified curves** on
parameterised TIER 0 families — clearly marked, never presented as generalization:

**Family A — campaign duration sweep (TRACK 1 question, §J).**
Campaigns of declared duration in the pre-registered buckets: `<7d`, `7–14d`, `14–30d`,
`30–60d`, `60–90d`, `>90d`. Measures **C1 recall and fragmentation as a function of
campaign duration**, with MAX_SPAN frozen. The purpose is to price the frozen rule, not
to tune it.

**Family B — actor-count sweep (§K).** One campaign, one shared host, **N distinct
compromised actors** for N = 1…6. Measures the **false-separation rate** of
E-ACTOR-INFRA against the number of compromised accounts.

**Family C — shared-infrastructure sweep (§L).** M genuinely separate campaigns
(M = 2…5) with disjoint actors sharing one host. Measures contamination and purity —
the case E-ACTOR-INFRA is *meant* to fix.

**Families B and C are the two populations §I requires**, and they are deliberately
adjacent: the same shared host, differing only in whether the actors belong to one
campaign or several. If the rule cannot separate them, that is exactly what these two
sweeps will show — as a rate, not a story.

All of this is **`TIER_0_CONTROLLED`**. It characterises a known risk; it does not
validate anything externally, and `assert_not_overclaimed()` enforces that.

---

## 5. Frozen before evaluation (§G)

C1 `MAX_SPAN` (30 days, inclusive, on the union) · E-ACTOR-INFRA (OP1 + OP3,
zero-parameter) · the actor taxonomy and placeholder vocabulary · event selection (whole
corpus) · incident scoring · `MIN_EVENTS`. Hashed into
`experiments/phase14/phase14_selection_manifest.json`; a test asserts the live
configuration still matches.

**No parameter is swept.** The sweeps vary the *corpus*, never the rule.

---

## 6. Arms (§H)

`A_current` · `B_c1` · `C_c1_actor_infra`, exactly as Phase 13 froze them. Where actor
semantics are absent, arm C is reported `UNAVAILABLE` — no actor mapping is invented.

---

## 7. Failure taxonomy (§O)

F1 detector · F2 event selection · F3 assembly · F4 campaign boundary · F5 schema/entity
· F6 calibration · F7 distribution shift · **F8 actor ambiguity (mandatory, new)** ·
F9 provenance/independence.

**F8 is the Phase 13 discovery given a name.** Expected to dominate Family B.

---

## 8. Claim policy (§Y)

`SUPPORTED` · `PARTIALLY_SUPPORTED` · `UNVERIFIED` · `REFUTED` · `BLOCKED` ·
`UNAVAILABLE` · `UNDERPOWERED`. **`UNAVAILABLE` is never converted to `FAIL`, and
`BLOCKED` is never converted to `PASS`.** Tests assert both directions.

`baseline_v2 = NOT_JUSTIFIED` stands unless an appropriate corpus appears — and none
will in this phase.

---

## 9. Predictions recorded before running

1. The external track ends `INDEPENDENT_INCIDENT_VALIDATION_UNAVAILABLE`; no candidate
   reaches `ACQUIRED_AND_VERIFIED`.
2. **Family A:** C1 recall is unaffected below 30 days and degrades only once campaign
   duration exceeds MAX_SPAN — i.e. R1 is a *threshold* effect, not a gradual one.
3. **Family B:** false separation rises with actor count; a 1-actor campaign is
   untouched and every N ≥ 2 campaign is split. R2 is therefore not an edge case but the
   rule's defined behaviour whenever a campaign spans accounts.
4. **Family C:** contamination falls monotonically under arm C — the rule works on the
   population it was designed for.
5. Consequence, if 3 and 4 both hold: **the policy is not mis-implemented; it is
   under-specified**, because both populations present identically at the input.

If a prediction is wrong, it is reported as wrong.

---

## 10. Deliverables

`packages/research/external_incident/{schema,provenance,gate,populations,analysis}.py` ·
`scripts/phase14_{inventory,validate,experiment,report}.py` ·
`tests/test_phase14_independent.py` (≥50) ·
`docs/research/PHASE14_INDEPENDENT_INCIDENT_VALIDATION.md` · `experiments/phase14/`.

`services/`, `packages/datasets/`, `baseline_v1.yaml` and the Phase 13 pre-registration
remain untouched.
