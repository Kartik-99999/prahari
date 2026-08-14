# PRAHARÍ — Release Checklist

**Status: `RELEASE_CANDIDATE` — REL-01 RESOLVED in Phase 18. 0 blockers.**
Generated evidence: `experiments/phase17/{audit,production_config,regression,release_status}.json`
and `experiments/phase18/{callgraph,regression,security_regression,release_status}.json`.

| | check | evidence |
|---|---|---|
| [x] | architecture frozen | `docs/architecture/PRAHARI_ARCHITECTURE_FREEZE.md` |
| [x] | production configuration frozen and hashed | `production_config.json` |
| [x] | declared parameters match live code | verified, no mismatches |
| [x] | research components isolated | no `services/` module imports torch or research packages |
| [x] | no accidental AI production dependency | torch = `RESEARCH_ONLY`, optional extra |
| [x] | no accidental E-ACTOR-INFRA activation | `DISABLED`, asserted by test |
| [x] | **no accidental fusion production dependency** | **Phase 18: `run_fusion` unreachable from both production entry points** |
| [x] | production selects the validated raw-UEBA percentile | `incidents.select_candidates()` |
| [x] | no silent fusion fallback | selector raises `CandidateSelectionUnavailable` |
| [x] | shipped path == validated path | 8/8 frozen corpora: identical event sets, byte-identical incidents |
| [x] | security regression after the selector change | 2265 checks, 0 failures |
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

## REL-01 — resolved

**Was (Phase 17):** `services/graph/incidents.py` thresholded anomaly-lift
`fused_score` while Phases 8–16 validated assembly on the raw UEBA score. The
validated configuration was not the shipped configuration.

**Now (Phase 18):** production selects with `select_candidates()` — the raw UEBA
percentile rank at the unchanged TAU of 0.90. `run_fusion()` is unreachable from
both production entry points. There is no fallback: the selector raises rather
than silently reinstating a refuted component.

**Proof, not assertion:**

| evidence | result |
|---|---|
| frozen regression, 8 corpora | event sets identical, incidents **byte-identical** |
| fusion reachability (symbol-level call graph) | unreachable from production; still found in all 3 evaluators (negative control) |
| mutation control | reintroducing `fused_score` makes the audit refuse the configuration |
| security regression | 2265 invariant checks, **0 failures** |
| baseline | **28 matched / 0 drifted / 0 blocked** |

## Open, and deliberately not fixed here

- **SEC-04** density amplification — MEDIUM, OPEN (unchanged since Phase 15).
- **P15-NONDET-01** — the `D_remove_half` attack drops events via `hash()`, which
  Python salts per process, so that one attack is not reproducible run-to-run.
  Discovered by Phase 18's security regression, affects no invariant, and is
  **not** caused by the selector change. Documented rather than patched during a
  reconciliation phase.

Nothing else stands between this and a release candidate.
