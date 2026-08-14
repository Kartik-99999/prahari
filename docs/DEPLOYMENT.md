# PRAHARÍ — Deployment Guide

> **Release status: `RELEASE_CANDIDATE`.** REL-01 was resolved in Phase 18 (§10).
> This describes the frozen architecture as shipped. It is a release candidate, not
> universally validated production software — the claim matrix and its limitations stand.

## 1. Architecture

See [`architecture/PRAHARI_ARCHITECTURE_FREEZE.md`](architecture/PRAHARI_ARCHITECTURE_FREEZE.md).

```
telemetry → normalization → UEBA → event selection → assembly (C1) → incidents
                                        ↓                              ↓
                                 M2 evidence queue              scoring → analyst → SOAR
```

## 2. Dependencies

Core install only: pandas, numpy, networkx, scikit-learn, neo4j driver.
**No torch. No GPU. No model server.** `torch` is a research extra and no `services/`
module imports it.

## 3. Configuration

One authoritative source: `packages/research/release/config.py`, hashed into
`experiments/phase17/production_config.json`.

Frozen: `TAU 0.90` · `CAMPAIGN_WINDOW 30 d` · `MIN_EVENTS 2` · `OP1 48 h` ·
`MAX_ENTITY_EVENTS 1500`. Raw-UEBA selection **ON**, fusion **OFF**, GNN **OFF**,
temporal DL **OFF**, anomaly-lift **RETIRED**, E-ACTOR-INFRA **OFF**, C1 **ON**, M2 **ON**.

**Do not change a threshold as a deployment tweak.** Every value traces to a phase; a
change is a research change with its own regression.

`PRAHARI_INSIDER_FUSION` exists in `services/graph/fuse.py` and can force the user
pivot on or off. It must be left unset in production, and fusion should not run at all
once REL-01 is resolved.

## 4. Resource requirements — measured, not projected

| events | hosts | runtime | peak memory |
|---|---|---|---|
| 1 000 | 50 | 0.29 s | 11.5 MB |
| 5 000 | 5 | 80.8 s | 2.88 GB |
| **10 000** | **10** | **172 s** | **5.76 GB** |
| 100 000 / 1 M | – | `PERFORMANCE_TEST_UNAVAILABLE` | – |

Growth is **quadratic in events sharing an entity** (measured exponent 1.887).
**Density is the cost driver, not volume.** `MAX_ENTITY_EVENTS = 1500` does not bind at
densities that already cost gigabytes.

> **Tested maximum is 10 000 events. No capacity claim is made beyond it.**
> Size the batch window accordingly and add a density budget before scaling.

## 5. Logging, provenance, audit

Every run must emit: git revision · config hash · input hashes · library versions ·
feature flags · assembly policy · evidence policy.

Every incident resolves to source events, entities, actor state, assembly policy,
assembly version and code revision. The merge audit records **accepted and refused**
merges with the literal rule that fired.

## 6. Failure behaviour

Fail closed. Malformed required fields are rejected at the schema (blank ids, non-datetime
timestamps, non-finite actors, duplicate ids). A dataset failing its fingerprint yields a
refusal to emit a metric, not a metric. The evidence queue is bounded by construction and
its eviction never blocks assembly.

## 7. Security assumptions

- **Entity and actor values are unauthenticated attacker-influenced input.** Any rule
  keyed on them inherits that trust boundary.
- Timestamps are as supplied; there is no trusted time source.
- Assembly runs offline over a bounded event set, not as a streaming service.
- Ground truth exists only in evaluation and is never shipped.

## 8. Monitoring

Watch: incident count per run · evidence-queue size and eviction rate · events reviewed ·
runtime and peak memory (density attack) · malformed-input rejection rate · any incident
exceeding MAX_SPAN (must be zero under C1).

## 9. Evidence retention

M2: 10 000 records / 90 days, oldest-first deterministic eviction, idempotent ingest.
**These bounds are `ENGINEERING_DEFAULT`, not empirically optimised** — set them from
real retention requirements. Orphan records are **queryable, never triageable**, and must
render visibly differently from incidents.

## 10. REL-01 — resolved

`services/graph/incidents.py` used to select events on `fused_score` (anomaly-lift, a
REJECTED component) while Phases 8–16 validated assembly on the raw UEBA score. **Phase 18
resolved this**: production selects with `select_candidates()` — raw UEBA percentile at the
unchanged TAU — `run_fusion()` is unreachable from production, and the selector raises
rather than falling back. Verified by a frozen regression (identical event sets,
byte-identical incidents on 8 corpora), a symbol-level reachability proof with a negative
control, and a mutation control.

**Operationally:** the incident path no longer needs `fuse.py:run_fusion` to have run.
`fused_score` may still appear in API responses when present; nothing selects on it.

## 11. SOAR boundary

`PRAHARÍ → evidence → incident → analyst validation → SOAR authorisation → action`.

**No destructive action may be executed automatically because an incident exists.**

## 12. Rollback and upgrade

Rollback: the production configuration is a hash. Revert the config, re-run
`phase17_freeze.py config`, confirm the hash matches the previous release, re-run
`make freeze-baseline` (28/0/0). Assembly is deterministic, so an identical input plus an
identical config reproduces identical incidents — a rollback is verifiable, not hoped for.

Upgrade: run `freeze-baseline`, the full test suite, `phase15-all` and `phase16-all`
before promoting. Any drift in the 28 claims blocks the upgrade.
