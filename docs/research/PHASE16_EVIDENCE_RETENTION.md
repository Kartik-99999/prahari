# SENTINEL Phase 16 — Sparse-Attack Evidence Retention

**Branch** `sentinel-phase16-evidence-retention` (from `sentinel-phase15-security-validation` @ `1f22e0f`)
**Status** complete · **104 new tests** · `make freeze-baseline` = **28 matched, 0 drifted, 0 blocked**
**Claim level `TIER_0_CONTROLLED`.** Plan: [`PHASE16_PLAN.md`](PHASE16_PLAN.md) ·
Pre-registration: [`phase16_preregistration.yaml`](../../experiments/phase16_preregistration.yaml).

---

## 1. Headline

> **SEC-01 is resolved — by a layer that touches nothing.**
>
> A separate evidence-retention layer drives `EVIDENCE_LOSS` from **4 → 0** with a
> **`FALSE_LINKAGE` increase of exactly 0**, while leaving incident count, incident
> membership, recall and MAX_SPAN enforcement **bit-identical** to the current system.

The fix was not to loosen assembly. It was to stop throwing the evidence away.

---

## 2. SEC-01 reproduced first (TABLE 2)

Mandatory before anything else. Stages 45 days apart, `MIN_EVENTS` frozen at 2:

| stage size | arm | incidents | malicious lost | recall | reproduced |
|---|---|---|---|---|---|
| **1** | A_current | 0 | 3 | **0.000** | ✔ |
| **1** | B_c1 | 0 | 3 | **0.000** | ✔ |
| **1** | C_c1_actor_infra | 0 | 3 | **0.000** | ✔ |
| 2 | all three | 3 | 0 | 1.000 | – |

Reproduced exactly under all three arms. **PR1 confirmed.**

---

## 3. A prediction that was wrong (TABLE 4)

The plan predicted evidence would vanish past **OP1 (48 h)**, since singletons form no
pair. **That is wrong**, and the sweep shows why:

| spacing | M0 malicious lost |
|---|---|
| 0 – 48 h | 0 |
| **48 h + 1 min** | **0** |
| 72 h · 7 d · 14 d | 0 |
| 30 d | 1 |
| **30 d + 1 min** | **3 (all)** |
| 60 d · 90 d | 3 (all) |

Singletons *do* form separate OP2 components — but **OP3 merges components sharing a
host within `CAMPAIGN_WINDOW`**, so they remain visible right up to 30 days.
**The binding constraint is `CAMPAIGN_WINDOW`, not OP1.** PR2 is reported as wrong.

This sharpens the attack: an adversary must space activity beyond **30 days**, not 48
hours — a materially higher cost than Phase 15's framing implied.

---

## 4. The three mitigations (TABLES 6, 7)

All are **strictly additive**: they observe what assembly discarded and never feed back.

| mitigation | mechanism | creates incidents? |
|---|---|---|
| **M0** | none — reference failure | – |
| **M1** | sub-`MIN_EVENTS` components emitted as `ORPHAN_OBSERVATION` | **no** |
| **M2** | bounded evidence queue (10 000 records / 90 days, oldest-first eviction) | **no** |
| **M3** | evidence *relations* outside the incident graph | **no** |

At every spacing beyond 30 days, **M0 loses all 3 malicious events; M1, M2 and M3 lose
0**, retaining them as orphan records. **`FALSE_LINKAGE` is 0 across the entire sweep
for every mitigation.**

---

## 5. Campaign structures (TABLE 5)

All ten declared structures, including two the earlier phases never had —
**sparse lateral movement** (one actor, four hosts, 40 days apart) and **sparse
credential theft** (three actors, one domain controller, 40 days apart), the realistic
shapes of this attack:

| structure | M0 lost | M1/M2/M3 lost | M1/M2/M3 orphaned |
|---|---|---|---|
| sparse lateral movement | **4** | **0** | 4 |
| sparse credential theft | **3** | **0** | 3 |
| isolated malicious event | **1** | **0** | 1 |

`R1` fails **only for M0** — the arm that by definition has no mitigation. M1, M2 and M3
satisfy every invariant on every row.

---

## 6. The two metrics, kept apart (TABLE 17)

| mitigation | `EVIDENCE_LOSS` | (M0's loss) | **`FALSE_LINKAGE` increase** | invariant failures | eligible |
|---|---|---|---|---|---|
| **M1** | **0** | 4 | **+0** | none | **✔** |
| **M2** | **0** | 4 | **+0** | none | **✔** |
| **M3** | **0** | 4 | **+0** | none | **✔** |

`FALSE_LINKAGE` is measured as the **increase over M0 on the same scenario**. Two
structures (`multi_campaign_shared_host`, `benign_bridge`) carry a pre-existing linkage
of 1 that **M0 already exhibits** — charging a mitigation for behaviour it did not cause
would misattribute an assembly property to the evidence layer. The delta is what the
pre-registration specifies, and it is **zero everywhere**.

**The two quantities are never summed.** Reporting a single score would let a mitigation
hide a correctness regression behind a recall gain — the exact failure P2 exists to
prevent.

---

## 7. Inertness, proven rather than asserted (TABLES 8–11, 15, 16)

**No mitigation changed incident count, membership, recall, or MAX_SPAN enforcement
anywhere** — R2, R3, R10 and R12 held on every one of the sweep, structure and
adversarial evaluations. **PR6 confirmed.**

**Adversarial carry-forward:** the full Phase 15 battery (timestamp manipulation,
duplication, replay, reordering, actor and entity spoofing, bridges, hubs, malformed
input, label injection) run against all four mitigations — **300 evaluations, R1 the
only invariant failing anywhere, and only for M0.**

**Mutation testing: 0 missed.** Each of R2–R12 was given a deliberately corrupted
implementation and detected it — orphan promoted to an incident, orphan merging
incidents, evidence mutating a source, non-deterministic output, provenance stripped,
labels made reachable, duplicate amplification, unbounded queue, MAX_SPAN bypass, silent
semantic change. **Two controls are included and correctly *not* flagged** — a harness
that flags everything proves nothing.

---

## 8. Resources (TABLE 13)

| events | mitigation | runtime | peak memory | evidence records | bounded |
|---|---|---|---|---|---|
| 1 000 | M1 | 0.015 s | 0.6 MB | 1 000 | ✔ |
| 1 000 | M2 | 0.016 s | 0.7 MB | 992 | ✔ |
| 10 000 | M1 | 0.162 s | 6.3 MB | **10 000** | ✔ |
| 10 000 | M2 | 0.168 s | 7.4 MB | 9 992 | ✔ |
| 100 000 | – | `PERFORMANCE_TEST_UNAVAILABLE` | | | |

**This is where M1 and M2 genuinely differ.** M1 emits one record per dropped component
and has **no intrinsic bound** — at 10 000 sparse events it sits *exactly at* the 10 000
declared limit, so beyond that it would exceed it. **M2 bounds storage explicitly** by
age and count with deterministic oldest-first eviction, and evicted 8 records at both
sizes. **PR4 confirmed, and the difference matters more than the retention numbers do.**

100 000 recorded `PERFORMANCE_TEST_UNAVAILABLE` — not extrapolated. No scalability claim.

---

## 9. Required questions

1. **SEC-01 reproduced exactly?** **Yes**, all three arms.
2. **At what spacing does evidence disappear?** **Beyond `CAMPAIGN_WINDOW` (30 d)** — not
   beyond OP1, correcting the plan's prediction.
3. **Can evidence be retained without creating incidents?** **Yes** — proven by R2, R3,
   R12 on every evaluation.
4. **Smallest semantic impact?** All three are equally inert; **M1 is the simplest**.
5. **Does any mitigation increase false linkage?** **No — increase is 0 everywhere.**
6. **Does any bypass MAX_SPAN?** **No** (R10).
7. **Does any create actor ambiguity?** **No** — the layer reads actor *state*, never
   keys merges on it.
8. **Is storage bounded?** **M2 yes, by construction. M1 no** — it has no intrinsic
   bound and reaches the declared limit at 10 k sparse events.
9. **Deterministic eviction possible?** **Yes** — oldest-first by `(timestamp, ids)`,
   proven invariant to insertion order.
10. **Survives adversarial manipulation?** **Yes** — 300 evaluations, no failure.
11. **Resource cost?** 0.16 s / 6–7 MB at 10 k events.
12. **Is SEC-01 resolved?** **Yes, at TIER 0**, by M1 or M2.
13. **What exact change resolves it?** Emitting sub-`MIN_EVENTS` components as
    `ORPHAN_OBSERVATION` records in a layer separate from incidents.
14. **If unresolved?** n/a.
15. **Is architecture freeze possible?** **Yes for the assembly + evidence architecture**
    — with the caveats in §11.

---

## 10. Recommendation

**Adopt M2 — the bounded evidence queue — as the SEC-01 resolution.**

M1 and M2 are equally effective and equally inert. **M2 is preferred for the single
reason M1 fails: bounded storage.** An unbounded evidence store under an adversary who
controls event volume is a resource-exhaustion primitive, and Phase 15 (SEC-04) already
showed density is the cheapest lever an attacker has. M2 gives the same retention with a
declared ceiling and deterministic eviction.

**M3 is research-only.** It retains evidence correctly, but relations spanning arbitrary
temporal distance are the easiest artefact to misread as incident membership. **PR5
confirmed.** It should not ship without a UI that makes the distinction unmissable.

**Architecture, as recommended:**

```
detection → events → incident assembly → INCIDENTS         (frozen, unchanged)
                          │
                          └──▶ evidence retention (M2) → ORPHAN / EVIDENCE RECORDS
```

---

## 11. What this does not establish

- **TIER 0 only.** Synthetic, deterministic corpora. This shows the mechanism is
  sound and inert, **not** that it generalizes — `INDEPENDENT_INCIDENT_VALIDATION`
  remains **UNAVAILABLE**.
- **Orphan records are not detections.** They are a queryable store. Whether analysts
  can use them is a workflow question no experiment here touches.
- **The 30-day boundary is a property of these corpora.** A real estate with different
  host-sharing patterns would move it.
- **M2's bounds (10 000 / 90 days) are declared, not derived.** They are placeholders
  for a real capacity decision.
- **Nothing about C1 or E-ACTOR-INFRA generalization changed.** E-ACTOR-INFRA stays
  **OFF**; `baseline_v2` stays **NOT_JUSTIFIED**.

---

## 12. Claim matrix (TABLE 18)

| claim | status |
|---|---|
| Detector generalization | SUPPORTED (unchanged) |
| Calibration transfer | REFUTED (unchanged) |
| C1 / E-ACTOR-INFRA / OT topology generalization | UNVERIFIED (unchanged) |
| Fusion / Temporal DL / GNN | REFUTED (unchanged) |
| Incident assembly generalization | BLOCKED (unchanged) |
| Assembly determinism under attack | SUPPORTED (Phase 15) |
| **Assembly evidence retention under attack** | **RESOLVED by M1/M2 (TIER_0_CONTROLLED)** |
| Baseline-v2 | NOT_JUSTIFIED (unchanged) |

---

## 13. Verification

| check | result |
|---|---|
| Phase 16 gates | **104 passed** |
| SEC-01 reproduction | **confirmed, all three arms** |
| `FALSE_LINKAGE` increase | **0 on every evaluation** |
| adversarial evaluations | **300**, R1 failing only for M0 |
| mutation testing | **0 missed**, controls correctly not flagged |
| thresholds changed | **none** (asserted by test) |
| `freeze-baseline` | **28 matched, 0 drifted, 0 blocked** |
| `baseline_v1.yaml`, `services/`, `packages/datasets/` | **unmodified** |

```bash
make phase16-verify phase16-reproduce phase16-sweep phase16-structures
make phase16-adversarial phase16-mutate phase16-resources phase16-report
```
