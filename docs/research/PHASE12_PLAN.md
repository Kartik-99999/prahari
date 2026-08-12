# SENTINEL Phase 12 — Incident-Response Corpus Foundation: EXPERIMENTAL PLAN

**Branch** `sentinel-phase12-incident-corpus` (from `sentinel-phase11-external-validation` @ `9a172f9`)
**Written BEFORE implementation.**

**This is an evaluation-infrastructure phase.** No model, no detector change, no
assembly change, no tuning. Everything is additive research infrastructure.

---

## 1. Why this phase exists

Phase 11 produced a sharply asymmetric result:

- the **detector** has independent external evidence (ROC-AUC 0.871, 17× PR lift on an
  independent OT HIL capture);
- the **assembly** has none, and **cannot** acquire any from the current corpus — 16
  capability failures, all schema incompatibility. No external dataset carries an actor
  field at all.

The wrong response is to weaken the evidence requirement — to treat `src_ip` as an
actor, derive timestamps from row order, or call a synthetic scenario "external". The
right response is to **write down the data contract that assembly evaluation actually
requires**, measure every candidate against it, and pre-register the next experiment so
its result cannot be chosen after the fact.

---

## 2. The question

> **What is the minimum real-world data contract required to evaluate PRAHARÍ's
> campaign-aware incident assembly scientifically?**

Phase 12 answers it by *constructing* the contract, not by arguing about it.

---

## 3. What gets built

| component | purpose |
|---|---|
| `packages/research/corpus/schema.py` | the event / entity / campaign / incident contract |
| `packages/research/corpus/provenance.py` | annotation source, method, confidence, tiers |
| `packages/research/corpus/capabilities.py` | capability flags + blocker registry |
| `packages/research/corpus/validation.py` | contract enforcement, canonicalisation, leakage guards |
| `packages/research/corpus/synthetic.py` | TIER 0 deterministic scenario corpus |
| `scripts/phase12_{inventory,validate,report}.py` | runners |
| `experiments/phase13_preregistration.yaml` | **immutable**, hashed, written before Phase 13 |

---

## 4. Actor semantics — frozen here

Carried forward from Phase 10, where a fail-open violation was found and fixed
(an actor literally named `"unknown"` had counted as a real distinct person).

| status | definition |
|---|---|
| `KNOWN` | present, non-empty after strip, not a declared placeholder |
| `MISSING` | field absent, `None`, or `NaN` |
| `UNKNOWN` | present but a declared placeholder (`""`, `-`, `unknown`, `n/a`, `null`, `none`) |
| `CONFLICTING` | ≥2 distinct KNOWN actors where one is expected |

Every actor field carries **both** `actor_status` and `actor_value`. `actor_value` is
non-null **only** when `actor_status == KNOWN`.

**Actor identity is never inferred** from IP, hostname, MAC, process or row order unless
the *source* explicitly documents that mapping — in which case the mapping itself is
recorded as provenance.

---

## 5. Dataset tiers — never conflated

| tier | meaning | may be described as |
|---|---|---|
| **TIER 0** | synthetic / generated | property + regression testing **only** |
| **TIER 1** | controlled lab / HIL capture | controlled-environment evidence |
| **TIER 2** | public real-world corpus | external validation |
| **TIER 3** | operational IR corpus | operational validation |

**A TIER 0 corpus is never external validation, and a TIER 1 capture is never
operational validation.** The tier is attached to every claim the corpus supports.

PRAHARÍ's own scenarios are TIER 0. HAI 21.03 is TIER 1. CIC-IDS-2017 and TON_IoT are
TIER 2 *for detection* — and unusable for assembly, which is exactly what the capability
matrix will record.

---

## 6. Capability flags — no single quality score

Twelve independent flags, each `AVAILABLE` / `PARTIAL` / `UNAVAILABLE` / `UNKNOWN`:
timestamps · entities · actors · campaign labels · incident labels · benign context ·
malicious context · multi-campaign · independent provenance · annotation provenance ·
licensing · redistribution.

A single "readiness score" would let a missing actor field be averaged away against a
good licence. The flags stay separate.

---

## 7. Blocker registry

Every capability gap becomes a durable, addressable record: `BLOCKER ID`, dataset,
missing capability, why it matters, possible resolution, legal status, owner, status.
B1 no actor · B2 no timestamp · B3 no campaign labels · B4 no incident labels ·
B5 licence unclear · B6 single campaign · B7 same generator.

This is what turns "assembly is unvalidatable" from a complaint into a work list.

---

## 8. Synthetic corpus — allowed, and labelled

A deterministic TIER 0 corpus covering the 25 required assembly edge cases (one/two/
three campaigns, overlapping, disjoint actors, shared host/user/network, benign and
malicious bridges, long/short campaigns, gaps, missing/unknown/conflicting actors,
high-degree hubs, transitive chains, stage-1/stage-2/both bridges, isolated malicious
events, benign-only components).

Each scenario declares its generating specification, and every generated corpus carries
`tier = TIER_0_SYNTHETIC` in its provenance. **It exists for property, adversarial,
invariant and regression testing — never as evidence of generalization.**

---

## 9. Ground-truth separation

`campaign_id`, `incident_id` and any label live in a **separate ground-truth object**
from the event stream. The production path receives events only.

Enforced three ways: structurally (labels are not on the event record), by AST check
(the production modules never name a label symbol), and by a runtime test (assembly
output is identical whether or not ground truth exists).

---

## 10. Phase 13 pre-registration

`experiments/phase13_preregistration.yaml`, written **now** and hashed, declaring
H1–H6, primary and secondary metrics, datasets, arms, splits, selection/exclusion/
missing-data rules, statistical plan (paired comparisons for deterministic scenarios,
pre-declared seeds for stochastic ones) and stopping rules.

**ROC-AUC may not be the sole headline.** Where a comparison is underpowered, the plan
requires reporting `UNDERPOWERED` rather than manufacturing significance.

Immutability is enforced by hashing the file into the manifest and asserting the hash in
a test — so a later phase cannot quietly edit the hypotheses it is testing.

---

## 11. Standing policy preserved

**`baseline_v2 = NOT_JUSTIFIED`.** Phase 12 changes no evidence, so it cannot change
that verdict. A test asserts it.

`INDEPENDENT_OT_ASSEMBLY_VALIDATION` remains an explicit open requirement: Phase 11's
OT evidence is **detector-level only** and does not validate OT topology, C1,
E-ACTOR-INFRA or assembly.

---

## 12. Claim matrix

Every project claim gets an explicit status — `SUPPORTED`, `PARTIALLY_SUPPORTED`,
`UNVERIFIED`, `REFUTED`, `BLOCKED` — with the data that supports it and the data that
does not. **`UNVERIFIED` is not a failure and `BLOCKED` is not a success**, and the
matrix is written so neither can be read as the other.

---

## 13. Predictions recorded before running

1. No existing dataset will satisfy the full assembly contract — the capability matrix
   will show `actors: UNAVAILABLE` for all four.
2. The blocker registry will be dominated by B1 (no actor) and B3 (no campaign labels).
3. A public corpus search will likely end in `PUBLIC_INCIDENT_CORPUS_UNAVAILABLE` for
   redistributable data meeting all of timestamps + entities + actors + campaign labels;
   candidates will be recorded with their exact gap rather than forced to pass.
4. The synthetic corpus will satisfy the contract fully — and that fact proves only that
   the contract is *satisfiable*, not that PRAHARÍ generalizes.

If a prediction is wrong, it is reported as wrong.
