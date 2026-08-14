# PRAHARÍ — Release Checklist

**Status: `RELEASE_BLOCKED` — 1 HIGH blocker (REL-01).**
Generated evidence: `experiments/phase17/{audit,production_config,regression,release_status}.json`.

| | check | evidence |
|---|---|---|
| [x] | architecture frozen | `docs/architecture/PRAHARI_ARCHITECTURE_FREEZE.md` |
| [x] | production configuration frozen and hashed | `production_config.json` |
| [x] | declared parameters match live code | verified, no mismatches |
| [x] | research components isolated | no `services/` module imports torch or research packages |
| [x] | no accidental AI production dependency | torch = `RESEARCH_ONLY`, optional extra |
| [x] | no accidental E-ACTOR-INFRA activation | `DISABLED`, asserted by test |
| [ ] | **no accidental fusion production dependency** | **FAILS — REL-01** |
| [x] | security suite green | Phase 15: 2 265 checks, 0 structural failures |
| [x] | SEC-01 resolved | Phase 16: `EVIDENCE_LOSS` 4→0, `FALSE_LINKAGE` +0 |
| [x] | M2 bounded | 10 000 records / 90 days, deterministic eviction |
| [x] | provenance working | 15/15 manifests traceable |
| [x] | audit working | accepted **and** refused merges explained |
| [x] | baseline 28/0/0 | `make freeze-baseline` |
| [x] | dataset fingerprints valid | all `AVAILABLE_MATCHED` |
| [x] | pre-registrations intact | phase13 and phase16 hashes MATCH |
| [x] | tests green | full suite passing |
| [x] | reproducibility verified | `docs/REPRODUCIBILITY.md` |
| [x] | deployment guide complete | `docs/DEPLOYMENT.md` |
| [x] | threat model complete | `docs/security/THREAT_MODEL.md` |
| [x] | final claim matrix complete | final research report §25 |
| [x] | limitations documented | freeze §12, §14 |
| [x] | scalability limitations documented | tested max 10k events; 100k/1M UNAVAILABLE |
| [x] | external-validation blockers documented | `INDEPENDENT_INCIDENT_VALIDATION_UNAVAILABLE` |
| [x] | rollback documented | deployment §12 |

## The one blocker

**REL-01 (HIGH)** — `services/graph/incidents.py` requires `fused_score` (anomaly-lift,
REJECTED in Phases 5–7) while Phases 8–16 validated assembly on the raw UEBA score.
The validated configuration is not the shipped configuration.

**Single next corrective action:** make raw-UEBA percentile selection the production path
in `services/graph/incidents.py`, as a declared change with its own regression against
the Phase 8–16 results; keep `run_fusion()` as `RESEARCH_ONLY`.

Everything else is green. This is the only item between `RELEASE_BLOCKED` and
`RELEASE_CANDIDATE`.
