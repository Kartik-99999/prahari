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
