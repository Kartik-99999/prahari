# SENTINEL Phase 16 — Sparse-Attack Evidence Retention: PLAN

**Branch** `sentinel-phase16-evidence-retention` (from `sentinel-phase15-security-validation` @ `1f22e0f`)
**Written BEFORE implementation**, alongside the hashed
[`experiments/phase16_preregistration.yaml`](../../experiments/phase16_preregistration.yaml).

No AI, no detector change, no threshold change. The three assembly arms are frozen.

---

## 1. The problem

Phase 15's SEC-01: an attacker who spaces malicious events beyond **both** the 48 h OP1
window and the 30-day `CAMPAIGN_WINDOW` produces only singleton components, which
`MIN_EVENTS = 2` then discards. Malicious recall goes **1.000 → 0.000** under *every*
arm, including current production. The evidence does not become wrong — it **ceases to
exist in the output**.

## 2. Why the obvious fixes are barred

Widening OP1, widening `CAMPAIGN_WINDOW`, or lowering `MIN_EVENTS` would all restore
recall. Each does so by making incidents larger and looser — trading a **visibility**
failure for a **correctness** failure, and re-opening the transitive-merge defect Phase 8
spent a whole phase closing. They are `DIAGNOSTIC_ONLY` here and may never be
recommended.

The pre-registration therefore states the requirement as **two properties in tension**:

- **P1** a malicious event must not vanish merely because its neighbours are sparse;
- **P2** the system must not link temporally distant events into one incident just to
  preserve recall.

**A mitigation that satisfies P1 by violating P2 has not fixed SEC-01.**

## 3. The architectural idea under test

> Retain the *evidence* without creating an *incident*.

```
events ──▶ incident assembly ──▶ INCIDENTS        (unchanged, frozen)
   │
   └─────▶ evidence retention ──▶ ORPHAN / EVIDENCE RECORDS   (new, separate)
```

The evidence layer is **strictly additive**: it observes what assembly discarded and
records it. It never feeds back. If it changed a single incident, it would have failed.

## 4. Mitigations (M0–M3)

| id | mechanism | creates incidents? |
|---|---|---|
| **M0** | none — the reference failure | – |
| **M1** | sub-`MIN_EVENTS` components emitted as `ORPHAN_OBSERVATION` | **no** |
| **M2** | bounded evidence queue (10 000 records, 90 days, deterministic oldest-first eviction) | **no** |
| **M3** | evidence *relations* between events at any distance, held outside the incident graph | **no** |

M2's bounds and eviction order are declared **before** evaluation precisely so an
unbounded store cannot be discovered to be "fine" after the fact.

## 5. The two metrics, never combined

- **`EVIDENCE_LOSS`** — malicious events appearing in *neither* an incident *nor* any
  evidence record.
- **`FALSE_LINKAGE`** — wrong incident-level linkage: contamination + false merges +
  false separations, **counted on incidents only**.

They are reported as two columns. Summing them into one score would let a mitigation
hide a correctness regression behind a recall gain, which is exactly the failure mode
P2 exists to prevent. **Material threshold for `FALSE_LINKAGE` is 0** — any increase
disqualifies a mitigation from production eligibility.

## 6. Experimental design

**Spacing sweep** across 14 declared points including `48h + 1min` and `30d + 1min`, to
locate exactly where evidence disappears without touching the windows.

**Ten campaign structures**, including two the earlier phases never had: *sparse lateral
movement* and *sparse credential theft* — the realistic shapes of the SEC-01 attack.

**Attacker adaptation**: spacing chosen deliberately to sit just past each boundary.

**The full Phase 15 adversarial battery** re-run against every mitigation, because a
mitigation that is safe only on benign input is not a security control.

**Twelve invariants R1–R12**, each paired with a deliberate corruption (orphan becomes
an incident, queue unbounded, eviction non-deterministic, labels reachable, …) that it
must detect. An invariant that has never failed is an untested assertion.

## 7. Predictions recorded in advance

1. SEC-01 reproduces exactly under all three arms.
2. Evidence disappears at spacing **> OP1**, not at the `CAMPAIGN_WINDOW` boundary —
   for singletons no pair ever forms, so the 30-day window is not the binding constraint.
3. **M1 reaches `EVIDENCE_LOSS = 0` with `FALSE_LINKAGE` unchanged**, because an orphan
   record creates no linkage of any kind.
4. M2 matches M1 on retention at bounded extra storage cost.
5. **M3 is the most dangerous**: relations across arbitrary distance are the easiest
   thing to misread as incident membership. Expected research-only.
6. **No mitigation changes incident count, membership or recall at all** — if one does,
   it has violated R12 and is disqualified regardless of its retention numbers.

If a prediction is wrong, it is reported as wrong.

## 8. Outcome policy

If a mitigation satisfies every eligibility criterion, it is recommended and SEC-01 is
resolved. **If every mitigation raises `FALSE_LINKAGE`, SEC-01 is retained as an
unresolved production blocker** and the architecture freeze stays blocked. Hiding that
would defeat the purpose of Phase 15 having found it.

## 9. Deliverables

`packages/research/evidence/{orphans,queue,relations,invariants,provenance}.py` ·
`scripts/phase16_{experiment,report}.py` · `tests/test_phase16_evidence.py` (≥75) ·
`docs/research/PHASE16_EVIDENCE_RETENTION.md` · `experiments/phase16/`.

`services/`, `packages/datasets/`, `baseline_v1.yaml` and every earlier
pre-registration remain untouched.
