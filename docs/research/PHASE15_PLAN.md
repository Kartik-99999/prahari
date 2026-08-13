# SENTINEL Phase 15 — Adversarial & Production Security Validation: PLAN

**Branch** `sentinel-phase15-security-validation` (from `sentinel-phase14-independent-incident-validation` @ `5be151a`)
**Written BEFORE implementation**, alongside [`docs/security/THREAT_MODEL.md`](../security/THREAT_MODEL.md).

**This is not a feature phase.** No new model, no threshold change, no benchmark
optimisation. The goal is to discover how PRAHARÍ can be manipulated or fail.

---

## 1. The question

> Can an attacker, a compromised log source, or an ordinary integration mistake
> manipulate PRAHARÍ's incident boundaries, incident identity, workload, or evidence
> integrity?

Phases 7–14 established *that* certain failure modes exist. Phase 15 asks whether an
**adversary can deliberately drive them**, and whether the resulting failure is **safe**
(fail-closed, explicit, deterministic, auditable) or **unsafe** (silent, non-deterministic,
unbounded).

---

## 2. Method: attacks derive from the threat model, not the reverse

The threat model is written first and lists T1–T18. Every attack family below cites the
capability it exercises, so no attack is chosen because it produces an interesting
result, and no capability is quietly skipped.

| family | capabilities | asset at risk |
|---|---|---|
| D1 timestamp | T2, T3, T4 | A1 boundaries, A3 separation |
| D2 duplication | T5, T12 | A1, A6 workload, A7 availability |
| D3 replay | T6 | A3 separation |
| D4 reordering | T4 | A2 determinism |
| D5 entity spoofing | T7, T9 | A1, A3 |
| D6 actor spoofing | T8 | A3 (E-ACTOR-INFRA) |
| D7 shared infrastructure | T9, T18 | A3 |
| D8 benign bridges | T10 | A3 |
| D9 malicious bridges | T11 | A3 |
| E `MIN_EVENTS` | T17 | **A4 evidence — malicious events disappearing** |
| F `MAX_SPAN` | T2, T17 | A1 |
| G high-degree hub | T12, T16 | A6, A7 |
| H malformed input | T14 | A4, fail-closed behaviour |
| I label injection | T15 | A5 provenance, evaluation integrity |

**`MIN_EVENTS` is treated as a primary security boundary**, not a tuning constant.
Phase 14 showed a C1 split can strand a fragment below it; if an attacker can *cause*
that split, they can make malicious events vanish from the output entirely. That is the
highest-consequence hypothesis in this phase.

---

## 3. Frozen — nothing is tuned

`MAX_SPAN` (30 d) · `MIN_EVENTS` (2) · `WINDOW` (48 h) · `CAMPAIGN_WINDOW` (30 d) ·
`MAX_ENTITY_EVENTS` (1500) · TAU · the actor taxonomy · E-ACTOR-INFRA semantics ·
the three arms. Hashed into `experiments/phase15/phase15_selection_manifest.json`,
with a test asserting the live values still match.

**A parameter changed to make an attack fail would be tuning against a test case.**
If an attack succeeds, the finding is recorded; a fix is considered only under §P.

---

## 4. Invariants under test (S1–S12)

Each becomes an executable predicate in `packages/research/security/invariants.py`,
evaluated on **every** adversarial scenario rather than on a chosen example. An
invariant that only ever passes proves nothing, so each is paired with a **deliberately
corrupted implementation** that it must reject — the mutation-testing discipline from
Phase 13, applied to security properties.

---

## 5. Severity policy (§O)

`CRITICAL` · `HIGH` · `MEDIUM` · `LOW` · `INFORMATIONAL`, each with attack, impact,
precondition, reproducibility, affected component, mitigation, residual risk.

**Severity is assigned from consequence and precondition, never from metric movement.**
An attack that changes incident count but loses no evidence and stays deterministic is
`INFORMATIONAL`; one that silently drops malicious events is `HIGH` or above regardless
of how small the metric delta looks.

Findings that merely re-express L1–L5 from the threat model are labelled
**`KNOWN LIMITATION`**, not presented as new discoveries.

---

## 6. No automatic fixing (§P)

Every finding is first documented, then dispositioned as `NO_FIX_REQUIRED` ·
`DOCUMENTED_LIMITATION` · `SAFE_STRUCTURAL_FIX` · `PRODUCTION_BLOCKER`.

A fix may be implemented **only** if it is deterministic, architectural, independently
justified, additive, and carries a regression test. **No fix will be made in this phase
that a reasonable person could call tuning**, and the pre-fix result is preserved either
way.

---

## 7. Performance and resource analysis (§T, §U)

Runtime, memory, and growth of edges / components / incidents at increasing event
counts. Sizes attempted: 1k, 10k, 100k, and 1M **if feasible in this environment**.

**If a size is not feasible, it is recorded as `PERFORMANCE_TEST_UNAVAILABLE`.** No
measurement is extrapolated, and **no scalability claim is made from a laptop**: the
report states the tested maximum and nothing beyond it.

---

## 8. Predictions recorded before running

1. **Determinism holds** — order invariance was already proven in Phases 8–13; an
   adversarial reordering should not break it.
2. **Label isolation holds** — structurally guaranteed since Phase 12.
3. **Benign bridging is drivable by an attacker** (L1 becomes an attack, not just a
   phenomenon).
4. **`MIN_EVENTS` stranding is drivable** — expected to be the highest-severity finding.
5. **Actor spoofing gives an adversary direct control over E-ACTOR-INFRA's splits**,
   in both directions, because actor strings are unauthenticated.
6. **Graph density is the weakest resource control**: `MAX_ENTITY_EVENTS` caps
   per-entity pairing but nothing caps the number of distinct entities, so a hub attack
   is expected to grow edges superlinearly.
7. Malformed input mostly fails closed at the schema, because Phase 12 built that
   contract — but fields the schema does not cover may pass through.

If a prediction is wrong, it is reported as wrong.

---

## 9. Claim policy

Phase 15 adds **security** findings. It may not upgrade C1 external generalization,
E-ACTOR-INFRA generalization, OT topology, or incident-assembly generalization —
`INDEPENDENT_INCIDENT_VALIDATION_UNAVAILABLE` stands, and `baseline_v2` remains
`NOT_JUSTIFIED`. A security assessment can only ever *lower* confidence in deployment
readiness, never raise the evidence tier.

---

## 10. Deliverables

`docs/security/THREAT_MODEL.md` (written) ·
`packages/research/security/{threats,mutations,invariants,provenance,resource_tests}.py` ·
`scripts/phase15_{experiment,report}.py` · `tests/test_phase15_security.py` (≥75) ·
`docs/research/PHASE15_SECURITY_VALIDATION.md` · `experiments/phase15/`.

`services/`, `packages/datasets/`, `baseline_v1.yaml` and the Phase 13 pre-registration
remain untouched.
