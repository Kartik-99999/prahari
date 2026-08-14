# PRAHARÍ — Incident Assembly Threat Model

**Scope:** the deterministic incident-assembly pipeline as frozen after Phase 14.
**Not in scope:** the UEBA detector's accuracy, model security, or the web console.

This document is written **before** the Phase 15 attack experiments, so the attacks
are chosen from the threat model rather than the threat model being written to match
whatever the attacks happened to find.

---

## 1. Assets

| id | asset | why it matters |
|---|---|---|
| A1 | **Incident boundaries** | an analyst triages *incidents*; wrong boundaries mean wrong triage |
| A2 | **Incident identity / determinism** | two runs disagreeing destroys auditability |
| A3 | **Campaign separation** | merging two intrusions hides one of them |
| A4 | **Event integrity** | timestamps, entities and actors are the evidence |
| A5 | **Evidence provenance** | an incident that cannot be traced to source events is not usable in an investigation |
| A6 | **Analyst workload** | an attacker who inflates the queue degrades response |
| A7 | **Availability of assembly** | resource exhaustion stops incident production |

## 2. Trust boundaries

```
   [ attacker-influenced ]        |        [ trusted ]
                                  |
  endpoint / network telemetry ───┼──▶ event ingestion ──▶ UEBA ──▶ selection
                                  |            (B1)
  attacker-chosen hostnames,      |
  usernames, IPs, timestamps,     ├──▶ entity extraction ──▶ similarity graph (B2)
  event volume, event content     |
                                  ├──▶ assembly: OP1..OP4, C1, E-ACTOR-INFRA (B3)
                                  |
  ground truth / campaign labels ─┼──▶ EVALUATION ONLY — must never cross into B3 (B4)
```

- **B1 ingestion** — the only boundary where malformed input can be rejected. Everything
  downstream assumes well-formed records.
- **B2 entity extraction** — entity *values* are attacker-controlled strings. PRAHARÍ
  treats them as opaque identifiers; it does not authenticate them.
- **B3 assembly** — deterministic, label-free. Its inputs are already attacker-influenced.
- **B4 evaluation** — labels live here and must never reach B3. Structurally enforced.

## 3. Adversaries

| id | adversary | capability |
|---|---|---|
| ADV-1 | **Intruder in the monitored estate** | generates real events; chooses hosts, accounts, timing, volume |
| ADV-2 | **Compromised collector / log source** | can forge, drop, delay, duplicate or reorder telemetry |
| ADV-3 | **Malicious insider with account control** | can act under several legitimate identities |
| ADV-4 | **Careless integrator** | not hostile; ships malformed fields, placeholder actors, clock skew |

ADV-4 is included deliberately: most of the failure modes below are reachable by
accident, and a system that only fails safely against deliberate attack is not safe.

## 4. Attacker capabilities (T1–T18)

T1 inject events · T2 modify timestamps · T3 delay · T4 reorder · T5 duplicate ·
T6 replay · T7 spoof entities · T8 spoof actors · T9 spoof infrastructure relations ·
T10 benign bridge · T11 malicious bridge · T12 high-degree hub · T13 remove telemetry ·
T14 malformed fields · T15 label injection · T16 graph-density exhaustion ·
T17 force fragmentation · T18 force merging.

## 5. Attack surface

| surface | control | attacker leverage |
|---|---|---|
| event volume | `MAX_ENTITY_EVENTS = 1500` (per-entity pairing cap) | **the only breadth control in stage 1** |
| timestamps | `WINDOW = 48h` (OP1), `CAMPAIGN_WINDOW = 30d` (OP3), `C1 MAX_SPAN = 30d` | timing chosen freely by ADV-1 |
| entity values | none — opaque strings | full control of hostnames/IPs/paths |
| actor values | placeholder vocabulary, fail-open | full control of usernames |
| component size | `MIN_EVENTS = 2` | **stranding boundary** |
| transitivity | OP2 and OP4 connected components | unbounded chaining |

## 6. Security objectives

S1 assembly cannot consume ground-truth labels · S2 input order does not affect output ·
S3 malformed required fields fail closed · S4 unknown actors never become known ·
S5 C1 incidents obey MAX_SPAN · S6 no event creation · S7 no event deletion ·
S8 no silent mutation of event data · S9 every incident is provenance-traceable ·
S10 duplicates cannot silently create new identities · S11 resource growth is
measurable · S12 E-ACTOR-INFRA's limitation stays explicit.

## 7. Known limitations carried in (not discovered by Phase 15)

| id | limitation | established |
|---|---|---|
| **L1** | A **benign event can bridge two campaigns** into one incident | Phase 7 / 8 |
| **L2** | OP2 and OP4 are **unbounded transitive closures**; pairwise legality does not imply component legality | Phase 8 |
| **L3** | **C1 splitting can strand a fragment below `MIN_EVENTS`**, losing it entirely | Phase 14 |
| **L4** | **E-ACTOR-INFRA is under-specified**: one campaign with N accounts and N campaigns sharing a host are structurally identical at the input | Phase 14 |
| **L5** | A **fixed percentile operating point** does not transfer across prevalence | Phase 11 |

These are inputs to the assessment. Phase 15 asks whether an **attacker can
deliberately drive them**, which is a different question from whether they occur.

## 8. Assumptions

1. Entity and actor strings are **not authenticated**. PRAHARÍ has no identity
   provider, so a spoofed hostname is indistinguishable from a real one.
2. Telemetry timestamps are **as supplied**; there is no trusted time source.
3. The detector and TAU are frozen and out of scope.
4. Assembly runs **offline over a bounded event set**, not as a streaming service.
5. Ground truth exists only in evaluation and is never shipped.

## 9. Residual risk statement (pre-assessment)

Because entity and actor values are attacker-controlled and unauthenticated, **any rule
keyed on them is manipulable by an adversary who can choose those values.** That is not
a defect to be patched inside assembly; it is a property of the trust boundary. Phase 15
measures how far that leverage extends and whether the failure modes are safe
(fail-closed, explicit, auditable) or unsafe (silent, non-deterministic, unbounded).

---

# Part II — Assessment results (Phases 15–17)

## 10. What the adversarial assessment found

2 265 invariant checks across 25 attacks × 5 targets × 3 arms. **Zero structural
failures.** Determinism, label isolation, event integrity, MAX_SPAN and provenance held
under every attack, including spoofed hostnames, duplicated events, actor collisions,
non-finite fields and adversarial ordering.

> **The system does not get confused under attack — it gets emptied.**

The dangerous class is not corruption. It is **silent evidence disappearance**.

## 11. SEC-01 — sparse-attack evidence loss — **RESOLVED (Phase 16)**

| | |
|---|---|
| **Severity** | HIGH |
| **Attack** | space malicious events beyond the merge windows so no component reaches `MIN_EVENTS` |
| **Effect** | **100% of malicious evidence discarded, under every arm including current production** |
| **Status** | **RESOLVED** by the M2 bounded evidence layer |

Assembly discarded sub-threshold components entirely, so a patient attacker paid only in
time. **M2** retains the discarded evidence as **orphan observations**:
`EVIDENCE_LOSS` **4 → 0**, `FALSE_LINKAGE` increase **exactly 0**, incident count,
membership, recall and MAX_SPAN **bit-identical**.

The fix is **strictly additive** — it changes no threshold and cannot create, merge or
alter an incident (**S13–S15**), and its storage is bounded (**S16**).

A Phase-15 prediction was corrected: the binding boundary is **`CAMPAIGN_WINDOW` (30 d),
not OP1 (48 h)** — OP3 reconnects singletons sharing a host — which makes the attack
**costlier** than first stated.

### M2 design

10 000 records / 90 days · oldest-first deterministic eviction on `(first_seen,
event_ids)` · idempotent by content key · read-only · every record carries corpus, arm,
reason and confidence. Orphan records are **queryable, never triageable**, and must
render visibly differently from incidents.

> **These bounds are `ENGINEERING_DEFAULT`, not empirically optimised.** Set them from
> real retention requirements.

## 12. Residual risks

| id | risk | severity | status | mitigation |
|---|---|---|---|---|
| **SEC-02** | E-ACTOR-INFRA is **information-theoretically ambiguous**: one campaign with N accounts and N campaigns sharing a host are identical at the input | MEDIUM | **ACCEPTED** | keep **OFF**; enable only with an authoritative account-linkage source — never inferred from usernames, hosts, IPs or proximity |
| **SEC-03** | **Entity spoofing**: a chosen hostname is indistinguishable from a real one | MEDIUM | **ACCEPTED — trust boundary** | authenticate telemetry upstream; assembly cannot fix this |
| **SEC-04** | **Density amplification**: cost is quadratic in events sharing an entity (exponent 1.887); `MAX_ENTITY_EVENTS = 1500` never binds at densities already costing gigabytes | MEDIUM | **OPEN** | bound the batch by density, not volume; monitor runtime and peak memory |
| **SEC-05** | **Benign bridging**: a legitimate shared asset can still join two campaigns within MAX_SPAN | LOW | **ACCEPTED** | C1 bounds the span; the merge audit records the rule that fired |

Two schema defects found and fixed in Phase 15: a whitespace-only `event_id` was
accepted, and `float('inf')` became an actor literally named `"inf"`.

## 13. REL-01 — raised Phase 17, **RESOLVED Phase 18**

| | |
|---|---|
| **Severity** | HIGH |
| **Disposition** | **RESOLVED** |

**Was.** `services/graph/incidents.py` selected events on `fused_score` (anomaly-lift,
**REFUTED** in Phases 5–7) while Phases 8–16 validated assembly on the **raw UEBA score**.
The validated configuration was not the shipped configuration, so no security result in
§10–§12 had been measured on the shipped selector.

**Now.** Production selects on the raw UEBA percentile at the unchanged TAU. `run_fusion()`
is unreachable from both production entry points, and the selector **fails closed** rather
than falling back to `fused_score`.

**The security results above were re-measured after the change: 2265 invariant checks,
0 failures.** The frozen regression additionally showed identical event sets and
byte-identical incidents on all eight corpora, so §10–§12 now describe the shipped path.

## 13a. P15-NONDET-01 — non-reproducible attack (Phase 18, LOW, OPEN)

`packages/research/security/threats.py` defines `D_remove_half` as
`drop_events(lambda e: hash(e.event_id) % 2 == 0)`. Python salts `str.__hash__` per
process, so the dropped set differs on every run — exactly 15 of 375 rows (5 targets × 3
arms), all of them `D_remove_half`.

**No invariant is affected** and this is **not** caused by the Phase 18 selector change:
the Phase 15 battery does not use `services/graph/incidents.py` at all, since
`packages/research/evaluation/harness.py` selects the entire corpus.

**Corrective action:** replace `hash()` with a stable digest, as a declared research
change with its own re-run. Until then the `D_remove_half` row values are not
reproducible figures and should not be cited as such.

## 14. Residual risk statement (post-assessment)

Assembly is deterministic, order-invariant, fail-closed, provenance-traceable and
bounded, and it holds these properties under adversarial input. **Its residual risks are
not corruption risks but visibility and cost risks**: an attacker cannot make PRAHARÍ say
something false, but can make it say nothing (SEC-01, mitigated by M2), can choose the
identifiers a rule keys on (SEC-02, SEC-03), and can make it expensive (SEC-04). These
are accepted and documented, not silently patched.

Since Phase 18 these statements describe the **shipped** path rather than a research arm:
the selector production uses is now the selector every one of these results was measured
on.
