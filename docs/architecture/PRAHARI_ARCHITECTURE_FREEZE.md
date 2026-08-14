# PRAHARÍ — Architecture Freeze

> **Status: `ARCHITECTURE_FROZEN` / `RELEASE_CANDIDATE`.** Phase 17 froze the
> architecture and found one release blocker, REL-01. Phase 18 resolved it — see §16.

**Phases 17–18 · branches `sentinel-phase17-architecture-freeze`,
`sentinel-phase18-rel01-production-reconciliation`**
**Release status: `RELEASE_CANDIDATE` — 0 blockers (REL-01 resolved, §16).**
**Architecture status: `ARCHITECTURE_FROZEN`.**

This is the authoritative specification of what PRAHARÍ is, derived from eighteen phases
of evidence. Every default names the phase that decided it.

This is a **release candidate**, not universally validated production software: the
claim matrix and its limitations (§12, §14) stand unchanged.

**Phase 17 changed nothing in `services/`.** A freeze that silently rewires production
to match its own document destroys the property it exists to establish.

---

## 1. Status vocabulary

| status | meaning |
|---|---|
| `PRODUCTION` | runs by default, evidence-supported |
| `RESEARCH_ONLY` | valid, reproducible, never a production dependency |
| `DISABLED` | implemented, off by default, needs an explicit precondition |
| `REJECTED` | measured and refuted; must not ship |
| `UNVERIFIED` | plausible but without independent evidence |
| `UNAVAILABLE` | cannot be tested with the data that exists |

---

## 2. The frozen pipeline

```
TELEMETRY
   ↓
NORMALIZATION                    entity extraction; host-map resolution
   ↓
UEBA / DETECTION                 classical, unsupervised            [PRODUCTION]
   ↓
EVENT SELECTION                  percentile budget at TAU = 0.90
   ↓
INCIDENT ASSEMBLY
   ├── OP1  similarity edge      shared entity within 48 h
   ├── OP2  components           connected components
   ├── OP3  meta merge           shared host/extip within 30 d
   ├── OP4  grouping + C1        MAX_SPAN on the union            [PRODUCTION]
   └── OP5  MIN_EVENTS = 2       drop sub-minimal components
   ↓
INCIDENTS                        deterministic sets of source events
   ↓
INCIDENT SCORING                 anom_mass + 3·hosts + 4·extips + 12·lateral + 0.2·span
   ↓
ANALYST  →  (explicit authorisation)  →  SOAR

in parallel, never feeding back:

SELECTED EVENTS
   ↓
M2 BOUNDED EVIDENCE QUEUE                                          [PRODUCTION]
   ↓
ORPHAN / SPARSE OBSERVATIONS  →  ANALYST QUERY / FORENSICS
```

**The evidence layer must never silently become an incident layer.** It is enforced by
S13–S16 and by the structural fact that an orphan record has no incident id, no score
and no campaign field.

---

## 3. Layers

**Detector** `PRODUCTION` — classical unsupervised UEBA. External evidence: ROC-AUC
0.871 / PR-AUC 0.346 against a 0.020 baseline (17× lift) on the independent HAI 21.03
HIL capture (Phase 11).

**Event representation** — `event_id`, `timestamp`, entities (host / process / file /
extip / user), actor state, activity. **No labels ever reach assembly** (S1).

**Event selection** — percentile budget at `TAU = 0.90` (top 10%). **Phase 11 REFUTED
calibration transfer**: realised FPR ranged 0.45×–1.33× of requested, and on a stream
with >55% attack prevalence the budget caps recall at ~0.18 regardless of detector
quality. The operating point must be set from local prevalence, not inherited.

**Graph / entity representation** — shared-entity similarity, OR-based, **no similarity
threshold** (Phase 9: the only gate is `weight > 0`, and IDF modulates weight but never
edge existence).

**Incident assembly + C1** — `C1 MAX_SPAN` validates the **union** of a candidate merge:
`max(ts) − min(ts) ≤ 30 days`, inclusive, accepted nearest-first in a content-derived
order. It closes the transitive defect where every pairwise merge is legal yet the
result spans 69–89 days (Phase 8).

**MIN_EVENTS = 2** — components below this are dropped. **This can strand sparse
malicious activity**, and that is precisely why M2 exists (§4).

**M2 evidence layer** `PRODUCTION` — §4.

**Provenance** — every incident resolves to source events, entities, actor state,
assembly policy, assembly version and code revision. Merge audit records both accepted
and refused merges with the literal rule that fired. **No opaque explanation layer.**

**Analyst / SOAR boundary** — §9.

---

## 4. M2 evidence-queue contract

| property | value |
|---|---|
| max records | **10 000** |
| max age | **90 days** |
| eviction | oldest-first by `(timestamp, event_ids)`; **insertion-order independent** |
| duplicates | idempotent by content key; re-ingest is a no-op |
| ordering | deterministic total order |
| persistence | in-memory per run; durability is a deployment concern |
| provenance | every record carries corpus id, arm, reason, confidence |
| query | read-only; orphans are **queryable, never triageable** |
| failure | bounded by construction; eviction never blocks assembly |

> **The bounds are `ENGINEERING_DEFAULT` and `NOT_EMPIRICALLY_OPTIMIZED`.** They are
> Phase 16 placeholders, preserved unchanged. They should be set from real retention
> requirements before deployment. No claim is made that 10 000 / 90 days is optimal.

**M1 is `RESEARCH_ONLY`** — equally effective at retention but with **no intrinsic
bound** (10 000 sparse events produce exactly 10 000 records). An unbounded evidence
store under an adversary who controls volume is a resource-exhaustion primitive.
**M3 is `RESEARCH_ONLY`** — relations spanning arbitrary temporal distance are the
easiest artefact to misread as incident membership.

---

## 5. Production defaults (frozen, hashed)

| component | value | status | deciding evidence |
|---|---|---|---|
| detector | UEBA | `PRODUCTION` | Phase 0, 11 |
| **fusion** | **OFF** | `REJECTED` | Phases 5–7: zero weak signals recovered, ΔTP = 0 |
| **anomaly-lift** | **RETIRED** | `REJECTED` | Phase 5: buries 69/87/100% of malicious events |
| GNN | OFF | `REJECTED` | Phases 3–4: a zero-parameter statistic beat it |
| temporal DL | OFF | `REJECTED` | Phase 2 |
| **C1 MAX_SPAN** | **ON** | `PRODUCTION` | Phase 8; Phase 10 byte-identical on s1/s2/OT |
| **E-ACTOR-INFRA** | **OFF** | `DISABLED` | Phase 14; Phase 15 SEC-02 |
| **M2 queue** | **ON** | `PRODUCTION` | Phase 16 |

Parameters — **frozen, read from `services/`, verified to match**:
`TAU 0.90` · `CAMPAIGN_WINDOW 30 d` · `MIN_EVENTS 2` · `OP1 48 h` ·
`MAX_ENTITY_EVENTS 1500` · `PR_ALPHA 0.85` (inert once fusion is OFF).

Configuration hash and live-code verification: `experiments/phase17/production_config.json`.

---

## 6. Research-vs-production component matrix

| component | status |
|---|---|
| MLP-AE · GRU · LSTM · Transformer · GCN | `REJECTED` |
| anomaly-lift | `REJECTED` |
| fusion operators F0–F5b | `RESEARCH_ONLY` |
| `F_ueba_only` (no-fusion selector) | `RESEARCH_ONLY` ← **see REL-01** |
| random / degree-preserving graph controls | `RESEARCH_ONLY` |
| E-ACTOR-INFRA | `DISABLED` |
| M1 orphan observations · M3 relations | `RESEARCH_ONLY` |
| C1 MAX_SPAN · M2 queue | `PRODUCTION` |
| **torch** | `RESEARCH_ONLY` — optional extra, **not imported by any `services/` module** (verified) |

---

## 7. Actor security contract

**Actor values are UNTRUSTED INPUT.** PRAHARÍ has no identity provider; a spoofed
username is indistinguishable from a real one.

- `KNOWN` / `MISSING` / `UNKNOWN` / `CONFLICTING`; `actor_value` is non-null **only**
  when `KNOWN`. Placeholders (`unknown`, `n/a`, `null`, `-`, …) and non-finite floats
  collapse to no-identity.
- **Never infer** identity, ownership, campaign membership or compromise relationship
  from strings, hosts, IPs, graph proximity or co-occurrence.
- **E-ACTOR-INFRA stays OFF** unless an authoritative account-linkage source exists.

> **The Phase 14 information limitation.** The same event structure can represent *one
> campaign using multiple compromised accounts* or *multiple campaigns sharing
> infrastructure*. At equal actor count the two are **structurally identical at the
> input** (measured). No actor-only rule can separate them, because the distinguishing
> information is not in the events. **This is an information limitation, not an
> algorithm bug**, and no amount of tuning removes it.

---

## 8. Security contract

S1 label isolation · S2 deterministic ordering · S3 fail-closed malformed input ·
S4 unknown-actor safety · S5 MAX_SPAN · S6 no invented events · S7 no silent deletion ·
S8 source immutability · S9 provenance · S10 duplicate safety · S11 bounded resources ·
S12 explicit E-ACTOR-INFRA limitation · **S13 M2 cannot create incidents** ·
**S14 M2 cannot merge incidents** · **S15 M2 cannot bypass MAX_SPAN** ·
**S16 M2 has bounded storage**.

Phase 15: **2 265 invariant checks, zero structural failures**. Phase 16: R1–R12 held on
every evaluation, 300 adversarial evaluations, 0 mutations missed.

---

## 9. Analyst / SOAR boundary

```
PRAHARÍ → evidence → incident → ANALYST VALIDATION → SOAR AUTHORISATION → action
```

**PRAHARÍ must not automatically execute a destructive response because an incident
exists.** Every phase from 5 onward found the system's own confidence signals weaker
than they appear; automated destructive action on that basis is not defensible.

Passed downstream: incident id, source events, timestamps, entities, actor state,
assembly explanation (accepted **and** refused merges), provenance, security warnings.

**An orphan evidence record must be visually distinct from an incident** — it has no
incident id, no score, and is labelled `LOW_CONFIDENCE`. It is queryable, not triageable.

---

## 10. Configuration safety

A production run must report: git revision · configuration hash · dataset/input hashes ·
library versions · feature flags · assembly policy · evidence policy. **No hidden
defaults.**

---

## 11. Scale — measured, not claimed

| events | hosts | runtime | peak memory | edges |
|---|---|---|---|---|
| 10 000 | 10 | **172 s** | **5.76 GB** | 5.0 M |

Growth is **quadratic (measured exponent 1.887)**; density, not volume, is the lever.
**100 000 and 1 M: `PERFORMANCE_TEST_UNAVAILABLE`** — not attempted, not extrapolated.

> **No scalability claim is made beyond 10 000 events.**

---

## 12. What is NOT claimed

Universal OT detection · universal OT topology benefit · external incident-assembly
generalization · external C1 generalization · external E-ACTOR-INFRA validity · a
universal 10% operating point · scalability beyond tested limits · autonomous SOC
operation · GNN, temporal-DL, fusion or anomaly-lift superiority.

---

## 13. Residual risks

| id | severity | risk | status |
|---|---|---|---|
| SEC-01 | HIGH | sparse spacing strands evidence | **RESOLVED by M2** (Phase 16) |
| SEC-02 | HIGH | actor fragmentation destroys evidence under E-ACTOR-INFRA | mitigated by keeping it OFF |
| SEC-03/05 | MEDIUM | actor/entity spoofing and bridges defeat separation | inherent to the trust boundary |
| SEC-04 | MEDIUM | quadratic graph density | **unmitigated**; needs a density budget |
| SEC-08 | INFO | unbounded identifier length, implausible timestamps | accepted |
| **REL-01** | **HIGH** | **shipped selector is a REJECTED component** | **OPEN — release blocker** |

---

## 14. Evidence tiers

Everything about **assembly** is `TIER_0_CONTROLLED`. The **detector** has TIER 1
independent evidence (HAI). **No assembly claim has external validation** —
`INDEPENDENT_INCIDENT_VALIDATION_UNAVAILABLE` (Phase 14), because no available corpus
carries timestamps + entities + actors + campaign labels together.

---

## 15. What the evidence actually says

The classical detector stayed strong. Temporal DL, GNNs and fusion did not justify their
complexity; anomaly-lift was actively harmful. Topology mattered narrowly, in OT only.
Incident assembly had real transitive-boundary defects, which simple deterministic
contracts fixed. E-ACTOR-INFRA exposed an information-theoretic ambiguity that no
algorithm can resolve. Adversarial testing exposed total evidence loss, and a separate
retention layer fixed it **without touching incidents at all**.

**Simpler deterministic mechanisms produced the strongest architecture.**

---

## 16. REL-01 — raised in Phase 17, **RESOLVED in Phase 18**

**The finding (Phase 17).** `services/graph/incidents.py` required a `fused_score`
column and thresholded it at TAU. `fused_score` is produced by `run_fusion()` — the
**anomaly-lift ratio**, refuted by Phases 5–7 — while **every assembly result in Phases
8–16 was measured with the raw UEBA percentile**. The validated configuration was not the
shipped configuration. Severity **HIGH**.

Phase 17 deliberately did not fix it: rewiring production during a freeze, with no
regression against the sixteen phases that justify the recommendation, is exactly the
silent unvalidated change a freeze exists to prevent.

**The fix (Phase 18).** Production selects with `select_candidates()` — the raw UEBA
percentile rank, at the **unchanged** TAU of 0.90, identical to the research operator
`F_ueba_only`. Assembly's merging and scoring logic is untouched; only how the candidate
set arrives changed. Callers that deliberately measure the fusion arm — the evaluators
behind the historical baseline claims `fusion_scenario1/2` and `ot_detection` — now pass
their event set explicitly, so every call site states its own selector.

**No fallback.** `CandidateSelectionUnavailable` is raised when the raw score is missing,
empty or non-finite. A fallback would reinstate a refuted component precisely when nobody
is watching.

**Evidence, not assertion:**

| check | result |
|---|---|
| frozen regression, 8 corpora (s1, s2, ot, MC1–MC4, MC8) | event sets identical; incidents **byte-identical** (sha256 match) |
| fusion reachability, symbol-level call graph | **unreachable** from both production entry points |
| negative control | the same analyser still finds `run_fusion` from all 3 evaluators |
| mutation control | reintroducing `fused_score` makes the audit refuse the configuration |
| security regression | **2265** invariant checks, **0** failures |
| baseline | **28 matched / 0 drifted / 0 blocked** |
| `fused_score` in `incidents.py` | **DOCUMENTATION_ONLY** — zero executable references |

**Status: `RELEASE_CANDIDATE` / `ARCHITECTURE_FROZEN`.**

The two mentions that remain in production are presentation pass-through
(`services/api/main.py` response fields, `services/attribution/agent.py` evidence
ordering); both tolerate the column's absence and neither selects events or assembles
incidents.
