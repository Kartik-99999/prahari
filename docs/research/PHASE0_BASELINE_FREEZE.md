# Phase 0 — Freeze the baseline

**Blueprint reference:** PRAHARÍ SENTINEL §14 Phase 0, §20 task 1.
**Exit criterion:** *"All existing metrics rerun."*
**Status:** met, with one honestly-recorded gap (CIC-IDS-2017).

## Why this comes first

Every later phase of SENTINEL — sequence models, temporal graph models, gated
multi-modal fusion, calibration — makes a claim of the form *"X improved and
nothing else regressed."* That sentence is unverifiable unless the "nothing
else" is pinned down first, by machine, at a known revision.

The blueprint is explicit about the failure modes this prevents (§17): tuning
thresholds on the final test set, hiding weak results, and reporting movement
that was really drift. A frozen manifest makes all three visible.

## What was built

| Component | Purpose |
|---|---|
| `packages/evaluation/metrics.py` | The blueprint's §11 metric vocabulary implemented once — event (ROC/PR/recall at FPR budgets), incident (campaign recall, purity, fragmentation, weak-signal recovery), calibration (ECE, Brier, reliability bins), and claim-checking types |
| `packages/evaluation/provenance.py` | Git revision + dirty flag, SHA-256 of every input artifact, library versions, **and the PRAHARÍ feature-flag state** |
| `packages/evaluation/runners.py` | One re-derivation per published claim, calling the frozen production code |
| `experiments/baseline_v1.yaml` | The immutable contract: each published number, its source, and its tolerance |
| `scripts/freeze_baseline.py` | Runs the manifest, diffs against published values, writes a stamped result manifest, **exits non-zero on drift** |
| `make freeze-baseline` | One command |

**Why feature-flag capture matters.** `PRAHARI_ENSEMBLE3`, `PRAHARI_SEQ_FEATURES`,
`PRAHARI_PEER_FEATURES`, `PRAHARI_INSIDER_FUSION` and `PRAHARI_OFFLINE` all
change results. A manifest that does not record them cannot be compared against
another manifest, so provenance captures them explicitly.

**Determinism.** Runners are seeded, network-free, and DB-free wherever
possible: incident assembly's Neo4j `:REACHED` lookup is replaced by the
event-derived lateral check `scenario2_eval.py` already uses. That substitution
was validated — it reproduces the published scenario-1 precision (0.217) exactly.

## Result — 25/25 active claims matched, 0 drift

Run at revision `796adbf` (pre-SENTINEL baseline):

| Experiment | Claim | Published | Observed |
|---|---|---|---|
| ueba_scenario1 | ROC-AUC | 0.9988 | **0.9988** |
| | PR-AUC | 0.868 | 0.8676 |
| | recall @1% FPR | 1.0 (13/13) | **1.0** |
| fusion_scenario1 | top-incident recall | 13 | **13** |
| | top-incident precision | 0.217 | 0.2167 |
| | weak signals recovered | 4/4 | **4/4** |
| ueba_scenario2 | ROC-AUC | 0.9987 | **0.9987** |
| | recall @1% FPR | 1.0 (45/45) | **1.0** |
| fusion_scenario2 | top-incident recall | 31 | **31** |
| | campaign fragmentation | 1 incident | **1** |
| ot_detection | ROC-AUC | 0.895 | 0.8951 |
| | malicious Modbus writes @1% FPR | 13/16 | **13/16** |
| attribution_scenario1 | technique accuracy | 92.3% | **92.3%** |
| adversarial_evasion | ROC under off-hours evasion | 0.915 | 0.9152 |
| | recall @5% FPR | 0.80 | **0.80** |
| soar_coverage | automation coverage | 75.0% | **75.0%** |
| audit_chain | ledger entries | 10 | **10** |
| mttd_scenario1 | MTTD after foothold | 1.66 d | **1.66 d** |
| | dwell before exfil | 17.04 d | **17.04 d** |

Every published number the repository claims is now machine-re-derivable in
about 5 seconds.

## The one blocked experiment — stated, not skipped

**`cicids2017_benchmark`** (macro ROC 0.845, DDoS 0.910, PortScan 0.781) could
**not** be re-derived: `data/benchmark/cicids2017/` is empty. The dataset is
gitignored and needs a network fetch from the Hugging Face mirror.

This matters more than the others, because CIC-IDS-2017 is the project's only
**public-benchmark** number and therefore its most defensible claim. It is
declared `status: blocked` in the manifest with the reason recorded, so it
appears in every run as an outstanding gap rather than quietly vanishing.

**Phase 1 closes it** via the dataset adapter interface (§20 task 2), which also
brings in the two additional datasets the blueprint requires.

## Two known limitations of this freeze

1. **Three claims are artifact-derived, not recomputed.** `soar_coverage`,
   `audit_chain` and `mttd_scenario1` read `data/metrics_slate.json`, which is
   written by the live loop against Postgres/Neo4j. They are marked
   `artifact_derived: true` and carry a `_source` field. A future revision
   should re-run the live loop under the manifest rather than trusting a
   checked-in artifact.
2. **Scale (~54k events/s) and the live-agent attribution numbers are not yet
   declared.** Scale needs a 1M-event run; the live agent is inherently
   non-deterministic run-to-run (documented in `LIVE_AGENT_RUN.md`), so it needs
   a distribution-based claim, not a point claim.

## How to use it

```bash
make freeze-baseline                      # verify every claim
make freeze-baseline ONLY=fusion_scenario2
```

Exit code is `0` only when every active claim matches. **Any phase that changes
detection or fusion must leave this green**, or explicitly amend the contract by
adding `baseline_v2.yaml` — the manifest is never edited in place, so a
regression cannot be hidden by moving the target.

## Related

- `notebooks/gnn_fusion_spike/FINDINGS.md` — the Phase-3 graph-DL spike, run
  *before* this freeze existed. Its baseline reproduction was hand-rolled; it
  should be re-pointed at `packages/evaluation` so its arms are measured with
  the same metric code as everything else.
