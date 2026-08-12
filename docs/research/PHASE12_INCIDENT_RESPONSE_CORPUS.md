# SENTINEL Phase 12 — Incident-Response Corpus Foundation

**Branch** `sentinel-phase12-incident-corpus` (from `sentinel-phase11-external-validation` @ `9a172f9`)
**Status** complete · **86 new tests** · `make freeze-baseline` = **28 matched, 0 drifted, 0 blocked**
**No AI, no model, no detector change.** `services/` and `packages/datasets/` unmodified.

Plan: [`PHASE12_PLAN.md`](PHASE12_PLAN.md).

---

## 1. What this phase is

Phase 11 ended with an asymmetry: the detector has independent external evidence, the
assembly has none and **cannot obtain any** from the available corpus. Phase 12 does not
try to argue around that. It writes the missing data contract as executable code,
measures every dataset against it, and pre-registers Phase 13 so its conclusions cannot
be selected after the fact.

The project has moved from **model research** to **evaluation infrastructure**, and this
document is deliberately about specifications rather than scores.

---

## 2. The contract (TABLE 1)

| field | type | nullable policy | provenance | semantics |
|---|---|---|---|---|
| `event_id` | str | required | corpus | stable unique identifier |
| `timestamp` | datetime | required | corpus | **true event time; never derived from row order** |
| `source` / `destination` | str\|None | nullable | corpus | addresses if declared |
| `entities` | tuple[Entity] | may be empty | corpus | typed, each with its own provenance |
| `actor_status` | ActorStatus | required | derived | KNOWN / MISSING / UNKNOWN / CONFLICTING |
| `actor_value` | str\|None | **non-null iff KNOWN** | corpus | principal identity, never inferred |
| `event_type` / `event_subtype` | str | required / nullable | corpus | activity class |
| `anomaly_label`, `campaign_id`, `incident_id` | — | **EVALUATION ONLY** | ground truth | **held in `GroundTruth`, never on the event** |

The last row is the design. An `IREvent` **has no label attribute at all**, so the
production path cannot leak what it was never given. A test asserts every symbol in
`LABEL_SYMBOLS` is absent from the event object.

---

## 3. Actor semantics (TABLE 7)

| status | meaning |
|---|---|
| `KNOWN` | present, non-empty, not a placeholder → `actor_value` set |
| `MISSING` | absent / `None` / `NaN` → `actor_value` **None** |
| `UNKNOWN` | a declared placeholder → `actor_value` **None** |
| `CONFLICTING` | ≥2 distinct KNOWN actors where one is expected |

Placeholders rejected: `""`, `-`, `?`, `n/a`, `na`, `null`, `none`, `nil`, `unset`,
`undefined`, `unknown`.

**Invariant: MISSING and UNKNOWN never satisfy "distinct actor" (fail-open).** This is
the defect Phase 10 found — an actor literally named `"unknown"` had been counted as a
real person — now frozen into the corpus contract rather than living only in the rule.

**Actor identity is never inferred** from IP, hostname, MAC, process or row order.

An **actor is a principal**; a host, IP, PLC or device is **infrastructure** (TABLE 8).
E-ACTOR-INFRA depends entirely on that distinction being real, so the schema enforces it.

---

## 4. Tiers (TABLE 3) — a type, not a footnote

| tier | may support |
|---|---|
| **TIER 0 synthetic** | property, invariant, adversarial, regression testing — **never external validation, never generalization** |
| **TIER 1 controlled lab / HIL** | controlled-environment evidence — **not operational validation** |
| **TIER 2 public real-world** | external validation, within its schema limits |
| **TIER 3 operational IR** | operational validation |

`assert_not_overclaimed()` **raises** if a result from a TIER 0/1 corpus is described as
external validation, independent validation, generalization or operational validation.
Six tests exercise it. The tier travels with the data rather than depending on who
writes the summary.

Classification: CIC-IDS-2017 and TON_IoT are **TIER 2**; HAI 21.03 is **TIER 1**;
PRAHARÍ's own scenarios and the Phase 12 synthetic corpus are **TIER 0**.

---

## 5. Annotation provenance (TABLE 9)

| source | maximum confidence |
|---|---|
| purple-team exercise · synthetic generator · dataset ground truth | GOLD |
| manual analyst · vendor | SILVER |
| **derived label** | **BRONZE** |

A derived label can never be GOLD, and `GroundTruth.assert_single_confidence()` raises
on silently mixed levels — otherwise the weakest annotation would inherit the authority
of the strongest.

---

## 6. Capability matrix (TABLE 2) — the reason Phase 11 failed

Twelve independent flags, no composite score. A single "readiness" number would let a
missing actor field be averaged away against a permissive licence, and the missing actor
field is exactly the problem.

| dataset | tier | timestamps | entities | **actors** | campaign | incident | multi-campaign |
|---|---|---|---|---|---|---|---|
| cicids2017.ddos | TIER 2 | ✗ | ✗ | **✗** | ✗ | ✗ | ✗ |
| cicids2017.portscan | TIER 2 | ✗ | ✗ | **✗** | ✗ | ✗ | ✗ |
| ton_iot.network | TIER 2 | ✗ | ✓ | **✗** | ✗ | ✗ | ✗ |
| hai.21_03 | TIER 1 | ✓ | ✗ | **✗** | ✗ | ✗ | ✗ |
| prahari.scenarios | **TIER 0** | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| phase12.synthetic_ir | **TIER 0** | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

Claim support:

| dataset | detector | C1 | E-ACTOR-INFRA | campaign sep. | incident quality | **external** |
|---|---|---|---|---|---|---|
| all four real datasets | ✓ | ✗ | ✗ | ✗ | ✗ | **✓** |
| both TIER 0 corpora | ✓ | ✓ | ✓ | ✓ | ✓ | **✗** |

> **The split is perfectly orthogonal.** Every corpus that is independent fails the
> assembly capabilities; every corpus that satisfies them is not independent. That single
> table is the whole of Phase 11's negative result, stated structurally.

**`PUBLIC_INCIDENT_CORPUS_UNAVAILABLE`** — prediction 3 confirmed.

---

## 7. Blocker registry (TABLE 6) — 19 open

Derived mechanically from the matrices, so it cannot drift from the measurements.

| id | datasets | missing capability | why it matters |
|---|---|---|---|
| **B1** | 4 | no actor field | E-ACTOR-INFRA's premise is not expressible |
| **B2** | 3 | no timestamp | every similarity edge needs \|dt\| ≤ WINDOW; C1 bounds a span |
| **B3** | 4 | no campaign labels | merging / fragmentation / separation undefined |
| **B4** | 4 | no incident labels | purity and contamination unscoreable |
| **B6** | 4 | single campaign only | cross-campaign contamination cannot arise |

Predictions 1 and 2 confirmed: B1 and B3 dominate. Each blocker carries a possible
resolution and an owner, which is what turns "assembly is unvalidatable" into a work
list.

---

## 8. The TIER 0 synthetic corpus (TABLE 10)

25 declared scenarios, rendered deterministically from `ScenarioSpec` — no randomness,
no seeds. Every one validates against the contract; **0 contract violations**.

Coverage includes the exact defects Phases 7–10 found: shared host with disjoint actors
(S05, the MC3 defect), benign bridge (S08), transitive chain spanning 36 days (S18),
stage-1 / stage-2 / both bridges (S19–S21), missing actor (S14), placeholder actor
(S15), actor conflict (S16), high-degree hub (S17), and entity-identical campaigns
(S24 — documenting an inherent limit, not a fixable defect).

**Prediction 4 confirmed, and it is the honest point:** this corpus satisfies the
contract completely. That proves the contract is **satisfiable** — nothing more. It is
TIER 0 and is not evidence that PRAHARÍ generalizes. The code refuses to let it be
described otherwise.

---

## 9. Ground-truth separation

Three independent guarantees:

1. **Structural** — `IREvent` has no label field; `GroundTruth` is a separate object,
   written to a separate file, hashed separately. A consumer can be handed the event
   file alone and be unable to see labels.
2. **Static** — `assert_module_label_free()` AST-checks the assembly path
   (`invariants.py`, `stage1/edges.py`): **0 leaks**. Two tests confirm the guard itself
   fires on a deliberately poisoned module.
3. **Documented exemption** — `corpus/{schema,validation,synthetic}.py` legitimately
   name campaign fields because they *define or produce* ground truth. They are listed
   as ground-truth-side rather than silently skipped.

---

## 10. Phase 13 pre-registration (TABLE 11)

`experiments/phase13_preregistration.yaml`, locked at
`sha256 983d85f179cc3c76a2cd046023b46732…`. A test re-hashes it and fails if it changed —
**amendments must be new files, never edits**.

Declares H1–H6, primary metrics (campaign recall, fragmentation, merging, contamination,
purity, incident count, events reviewed, events per campaign), secondary metrics, the
three fixed arms, entry conditions, selection/exclusion/missing-data rules, the
statistical plan and stopping rules.

Two clauses matter most:

- **ROC-AUC may never be the headline** — Phase 11 showed ROC-AUC 0.91 coexisting with
  recall 0.14 at the frozen operating point.
- **Underpowered comparisons are reported as `UNDERPOWERED`**, never tested into
  significance. With deterministic arms on identical inputs, no inferential test is
  meaningful and none will be reported.

---

## 11. Claim matrix (TABLE 12)

> **UNVERIFIED is not a failure. BLOCKED is not a success.**

| claim | status | supported by | not supported by |
|---|---|---|---|
| Detector generalization | **SUPPORTED** | hai.21_03 (TIER 1), CIC DDoS | no TIER 3 operational data |
| Calibration transfer | **REFUTED** | Phase 11: FPR 0.45×–1.33× | — |
| C1 generalization | **UNVERIFIED** | in-domain only (Phase 8) | no external corpus with timestamps + entities |
| E-ACTOR-INFRA generalization | **UNVERIFIED** | in-domain only (Phases 9–10) | no corpus with an actor field |
| OT topology generalization | **UNVERIFIED** | PRAHARÍ `ot` (TIER 0) | HAI has no entities |
| Fusion benefit | **REFUTED** | Phases 5–7 | — |
| Temporal DL benefit | **REFUTED** | Phase 2 | — |
| GNN benefit | **REFUTED** | Phases 3–4 | — |
| Incident assembly generalization | **BLOCKED** | — | `PUBLIC_INCIDENT_CORPUS_UNAVAILABLE`, 19 open blockers |
| **Baseline-v2** | **NOT_JUSTIFIED** | — | requires incident-level external validation |

`INDEPENDENT_OT_ASSEMBLY_VALIDATION` remains an explicit **OPEN_REQUIREMENT**: Phase 11's
OT evidence is detector-level only and validates neither OT topology, nor C1, nor
E-ACTOR-INFRA, nor assembly.

---

## 12. What would unblock the project

Ranked by what each would actually settle:

1. **A purple-team or cyber-range capture with retained event time, entity structure,
   authenticated principals, and exercise-derived campaign annotation.** This is the one
   artefact that would move `Incident assembly generalization` from BLOCKED to testable.
   Purple-team records can carry GOLD confidence because the party that produced the
   activity annotated it.
2. **An independent OT capture with entity structure** — would settle the OT topology
   claim that HAI cannot.
3. **A prevalence-aware operating point** — Phase 11's calibration blocker, independent
   of corpus availability, and selectable on development data today.
4. **A pre-registered categorical encoding for TON_IoT**, unblocking it at detector level.

---

## 13. Artifacts and reproduction

| path | contents |
|---|---|
| `packages/research/corpus/schema.py` | event / entity / campaign / incident contract |
| `packages/research/corpus/provenance.py` | tiers, annotation sources, overclaim guard |
| `packages/research/corpus/capabilities.py` | 12 flags, claim requirements, blockers |
| `packages/research/corpus/validation.py` | enforcement, canonicalisation, leakage guards |
| `packages/research/corpus/synthetic.py` | 25 declared TIER 0 scenarios |
| `experiments/phase12/inventory.json` | TABLES 2–6 |
| `experiments/phase12/corpus_validation.json` | TABLE 10 |
| `experiments/phase12/synthetic_ir/` | rendered corpora, events and ground truth **in separate files** |
| `experiments/phase13_preregistration.yaml` | **locked** |
| `tests/test_phase12_corpus.py` | 86 gates |

```bash
make phase12-inventory   # contract vs every existing dataset
make phase12-validate    # render + enforce + lock the pre-registration
make phase12-report      # TABLES 1-12
make freeze-baseline     # 28 matched, 0 drifted, 0 blocked
```

## 14. Verification status

| check | result |
|---|---|
| Phase 12 gates | **86 passed** |
| synthetic scenarios | **25 rendered, 0 contract violations** |
| assembly-path label leakage | **0** (guard verified to fire on a poisoned module) |
| `IREvent` label fields | **none — structurally label-free** |
| TIER 0 overclaim | **rejected** |
| pre-registration | **locked and hash-verified** |
| `freeze-baseline` | **28 matched, 0 drifted, 0 blocked** |
| `baseline_v1.yaml` | untouched |
| `services/`, `packages/datasets/` | **unmodified** |
| baseline-v2 | **NOT_JUSTIFIED** (unchanged, and asserted by test) |
