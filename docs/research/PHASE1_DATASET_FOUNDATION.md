# Phase 1 — Dataset foundation

**Blueprint reference:** PRAHARÍ SENTINEL §14 Phase 1, §20 task 2.
**Goal:** a content-addressed, reproducible, dataset-agnostic evaluation layer.
**Status:** complete. CIC-IDS-2017 unblocked and reproduced bit-exactly; two
complementary datasets added; `make freeze-baseline` now reports **28 matched,
0 drifted, 0 blocked** (was 25 / 0 / 3).

This phase is infrastructure and reproduction. **No model was tuned, no
threshold moved, no published value changed.**

---

## 1. What the existing CIC protocol actually does

Recorded before writing any code, because the adapter had to reproduce this
rather than invent a better version. From `services/ueba/benchmark.py`:

| Stage | Behaviour |
|---|---|
| Preprocess | strip column whitespace; `Label != BENIGN` → binary; drop label column; `to_numeric(errors="coerce")`; ±inf → NaN → `0.0` |
| Feature selection | **drop zero-variance columns, computed over the whole file** |
| Subsample | deterministic stratified sample to 80 000 rows; single `default_rng(42)` consumed in class order (0, then 1) |
| Split | stratified 50/25/25; a single `default_rng(42)`, per-class shuffle, cuts at `int(n*0.5)` / `int(n*0.75)` |
| Transform | `sign(x)·log1p(|x|)` → `RobustScaler` **fit on train-benign only** → clip ±1e6 |
| Detectors | IForest(200, seed 42), ECOD, COPOD — all fit on **train-benign only** |
| Calibration | per-detector z-score from that detector's train-benign scores |
| Selection | retain detectors with **validation** ROC > 0.5; degenerate guard keeps the best |
| Threshold | quantile of **validation-benign** ensemble scores at the FPR budget |
| Metrics | ROC-AUC, PR-AUC, detection rate on the disjoint **test** split |

Seeds: `42` everywhere (subsample, split, IForest).

### Leakage assessment

| Risk | Verdict |
|---|---|
| Zero-variance column selection uses statistics over **all** rows, including test | **Real but mild transductive dependency.** PRESERVED, not fixed — changing it would change the published number, and this phase is reproduction. Recorded in the adapter as `notes["known_leakage"]` so Phase 2 can address it as its own measured change. |
| Detector retention uses validation labels | Legitimate and documented — validation, never test. |
| Threshold chosen on validation-benign | Legitimate. |
| Scaler fit on train-benign only | Correct. |
| Test labels | Touch only the final metric computation. |

**We did not silently improve any of this.** The one questionable step is
documented and left alone.

---

## 2. Architecture

```
packages/datasets/
  contract.py     DatasetIdentity · DatasetSource · RawArtifact · CanonicalDataset
                  SplitManifest · DatasetFingerprint · FieldRole · DatasetStatus
  fingerprint.py  four-layer content hashing + drift localisation
  splits.py       stratified_random · temporal · entity_holdout · predefined
                  + cicids_legacy_5025_25 (frozen compatibility shim)
  validation.py   the validation battery
  protocol.py     the frozen unsupervised benchmark, dataset-agnostic
  registry.py     adapter registry + status resolution against the lock
  adapters/       base · cicids2017 · ton_iot · hai

experiments/
  datasets/fingerprints.lock.json   the expected content hashes
  baseline_v1_overlay.yaml          additive unblock of the CIC experiment

scripts/  fetch_datasets.py · datasets_cli.py
tests/    37 tests
```

### The leakage barrier

Every canonical column carries a `FieldRole`. Only `FEATURE_NUMERIC` and
`FEATURE_CATEGORICAL` are model-consumable; `LABEL` and `ATTACK_FAMILY` are
evaluation-only. `CanonicalDataset.model_matrix()` is the single supported way a
model reads data, and it **raises** — rather than silently dropping — if ground
truth is roled as a feature, after re-running PRAHARÍ's existing
`assert_no_leakage` name guard.

Structural fields (`event_id`, `timestamp`, entities, endpoints) are a third
category: legitimate for splitting, grouping and graph construction, but never
handed to a model as raw features.

### Absent fields are absent

Where a source genuinely lacks a field, the canonical form omits it and
`notes["absent_roles"]` says so. Nothing is fabricated:

| | CIC-IDS-2017 | TON_IoT | HAI 21.03 |
|---|---|---|---|
| timestamps | **no** | **no** | **yes** (1 s) |
| entities | **no** | **yes** (src/dst IP) | no |
| attack families | yes (2) | yes (10) | yes (per-process) |

**No single dataset has both timestamps and entities.** That is a real finding
with consequences for Phase 2: HAI is the temporal dataset, TON_IoT is the
entity/graph dataset, and CIC is neither — it is flow statistics only.

---

## 3. Dataset selection — and what was rejected

### Selected

**CIC-IDS-2017 (PortScan + DDoS)** — required; the project's only public
benchmark. UNB, research use with citation, **not redistributable**. Canonical
distribution is registration-gated, so the identical MachineLearningCVE CSVs
come from the public mirror `c01dsnap/CIC-IDS2017` documented in
`data/README.md`. The substitution is explicit and the raw SHA-256 is recorded —
it is not a silent mirror swap.

**TON_IoT (network)** — modern IoT/IIoT. Chosen because it supplies what CIC
cannot: `src_ip`/`dst_ip` entities, protocol/service categoricals, and a 10-way
attack family label, in 30 MB. UNSW Canberra, research use with citation, not
redistributable.

**HAI 21.03** — ICS/OT process telemetry. Chosen because it supplies real
**1-second timestamps** with attack labels, and because PRAHARÍ's OT plane is
currently synthetic. Collected from a hardware-in-the-loop testbed (boiler,
turbine, water treatment, HIL). **CC BY-SA 4.0 — the only cleanly
redistributable dataset of the three**, fetched from the maintainers' own GitHub
repository rather than a third-party mirror.

### Rejected, with reasons

| Candidate | Why rejected |
|---|---|
| **CERT Insider Threat (r4.2)** | **Licensing.** The EULA (`answers/license.txt`) prohibits distribution and derivative works except minimal research reproduction, states the agreement "will require a license fee or other consideration", and binds the downloader on access. The available copy is a third-party HF mirror whose authorisation cannot be verified. Accepting that agreement is not a decision to make implicitly. Also 16.19 GB (`http.csv` alone is 14.5 GB). **This was the first-choice insider dataset and was dropped on licence grounds, not technical ones.** |
| **UNSW-NB15** | Redundant — a third NetFlow-shaped benchmark alongside CIC, which the brief explicitly warns against. The widely-mirrored partitioned train/test CSVs also drop source/destination IPs *and* timestamps, so they add neither entities nor temporal structure. Retained as the documented fallback in `data/README.md`. |
| **CICIoT2023** | Modern IoT but ~13 GB, and again flow-statistics-only in the common mirrors — the same feature shape as CIC, so it duplicates coverage at high download cost. |
| **NF-ToN-IoT-v2** | The NetFlow-converted TON_IoT: conversion discards the protocol/service richness and entity detail that made TON_IoT worth adding. |
| **SWaT / WADI** | Require a signed request form with iTrust; not publicly downloadable, so they fail the accessibility and reproducibility criteria. |

---

## 4. Provenance and drift localisation

Four independent hashes, layered so a difference identifies **which layer moved**:

| Hash | Changes when |
|---|---|
| `raw_sha256` | the downloaded bytes differ → source data changed |
| `feature_schema_sha256` | column names / roles / dtypes differ → schema changed |
| `canonical_sha256` | the normalized frame differs → **the adapter changed** |
| `split_sha256` | the partition differs → **the split changed** |

`compare_fingerprints` checks them in that order and returns the earliest
mismatch, because later ones are consequences:

`AVAILABLE_MATCHED` · `MISSING` · `RAW_HASH_MISMATCH` · `ADAPTER_DRIFT` ·
`SPLIT_DRIFT` · `METRIC_DRIFT`

**The property this buys:** `METRIC_DRIFT` can only be reported once every data
layer has matched. A changed preprocessing pipeline is reported as
`ADAPTER_DRIFT` with the message *"any metric change is preprocessing, not model
performance"* — it can never masquerade as a model regression. The CIC runner
enforces this too: it refuses to emit a number at all unless both subsets are
`AVAILABLE_MATCHED`.

Canonical hashing is row-order-independent (normalised by `event_id`) but
value-sensitive, so a harmless reordering is not flagged while a single changed
cell is.

---

## 5. Split manifests

Splits are **materialized** — the actual record ids per partition, hashed — not
a `random_state` buried in a script.

| Strategy | Use |
|---|---|
| `cicids_legacy_5025_25` | frozen shim reproducing `benchmark.py::_split` exactly, including single-rng consumption order |
| `stratified_random` | general class-balanced partition |
| `temporal` | train on the past, test on the future (blueprint §10 temporal generalization) |
| `entity_holdout` | whole entities held out; no entity spans two partitions |
| `predefined` | the dataset ships its own (HAI) |

The historical CIC result uses its **original** protocol. `temporal` and
`entity_holdout` exist for Phase 2+ generalization experiments and are
**separate experiments** — they do not replace the historical baseline.

HAI ships attack-free train files and labelled test files but no official
validation split; our declared protocol is `train1 → train`, `test1+test2 → val`,
`test3..5 → test`, so detector selection never touches the test partition.

---

## 6. CIC-IDS-2017 reproduction — the acceptance criterion

**Before:** `cicids2017_benchmark` was `status: blocked` — `data/benchmark/cicids2017/`
was empty and the number could not be re-derived at all.

**After:** acquired (2 files, 154 MB, SHA-256 recorded), routed through
`CICIDS2017Adapter` + `packages/datasets/protocol.py`.

| Metric | Published (v1) | Original script | **Via adapter** | Δ vs published |
|---|---|---|---|---|
| macro ROC-AUC | 0.845 | 0.8452 | **0.8452** | +0.0002 |
| DDoS ROC-AUC | 0.910 | 0.9099 | **0.9099** | −0.0001 |
| PortScan ROC-AUC | 0.781 | 0.7805 | **0.7805** | −0.0005 |
| DDoS detection @10% FPR | 84.6% | 84.59% | **84.59%** | — |

The adapter path is **bit-identical to the original script**, not merely within
tolerance: identical ROC values, identical per-detector validation ROCs
(`IForest 0.9097 / ECOD 0.3852 / COPOD 0.3562` on DDoS), identical detector
retention, identical FPR sweep. All three claims land inside the tolerances
declared in the immutable v1 manifest.

**Incidental confirmation:** the ML-1 degeneracy guard was observed working on
real data — ECOD (val-ROC 0.086) and COPOD (0.007) are auto-dropped on PortScan,
leaving IForest alone. `RESULTS.md` §7 claims exactly this; it is now reproducible.

---

## 7. Phase 0 integration — without touching v1

`baseline_v1.yaml` declares the CIC experiment `status: blocked`. Editing that
file to unblock it would be editing the contract to make a result pass — the
precise failure mode the contract exists to prevent.

Instead, `experiments/baseline_v1_overlay.yaml` is an **additive overlay** that
may only:

* flip `status` between `active` and `blocked`
* record `unblock_reason`, `requires_datasets`, `evidence`

`packages/evaluation/overlay.py` enforces this by comparing a protected
signature — `(id, runner, args, [(claim key, published, tolerance)])` — before
and after application, and raising `OverlayViolation` on any change. Attempting
to set a claim value, a tolerance, a runner or unknown args is rejected. Tests
assert all four rejections.

**v1 on disk is unmodified**, and a test asserts its twelve headline published
values against constants transcribed from README/RESULTS — so an edit to the
contract fails the suite regardless of what the code does.

### Evidence classes

| Class | Meaning |
|---|---|
| `recomputed` | re-derived from raw inputs by running the code |
| `artifact_derived` | read from a stored artifact of an earlier live run (`soar_coverage`, `audit_chain`, `mttd_scenario1`) |
| `external_blocked` | cannot be re-derived here; reported, never skipped |
| `stochastic_distribution` | inherently non-deterministic; supported by mean/sd/n over runs, **never a fake point value** |

`Observation` supports both point values and distributions. Nothing produces
stochastic observations yet — Phase 1 only makes the schema capable of it, so
future live-agent metrics need not be flattened into deterministic-looking
numbers.

---

## 8. Validation results

`make datasets-verify` — **65 checks, 0 failures, 0 warnings** across four
dataset entries.

Per dataset: row count, duplicate ids, null ids, timestamp parseability (or a
declared absence), label binarity and class balance, NaN/Inf in features,
missing-value rate, **feature/ground-truth separation**, label-like feature
names, full role coverage, split validity (overlap + coverage + emptiness),
split hashing, entity-holdout containment, and **determinism re-runs** of both
canonicalization and split generation.

| Dataset | Records | Model features | Roles present | Attack rate | Split |
|---|---|---|---|---|---|
| `cicids2017.portscan` | 80 000 | 68 | flow features only | 0.555 | legacy 40000/19999/20001 |
| `cicids2017.ddos` | 80 000 | 68 | flow features only | 0.567 | legacy 40000/19999/20001 |
| `ton_iot.network` | 211 043 | 32 | + endpoints, families | 0.763 | stratified 105521/52761/52761 |
| `hai.21_03` | 618 006 | 79 | + timestamps, families | 0.0145 | predefined 216001/162002/240003 |

Canonicalization and split generation are **deterministic**: re-running produces
identical hashes for every dataset.

### A false positive found and fixed

The label-name heuristic initially used substring matching and flagged
`dns_qclass` (contains "class") as a suspected label column. That is a check
that cries wolf, and a check people learn to ignore is worse than no check. It
now matches on underscore/dash-separated **tokens**, with a test asserting
`dns_qclass`, `http_status_code` and `P1_B2004` pass while `label`, `attack_P1`
and `gt_x` fail.

---

## 9. Tests — 37, all passing

Every gate is tested by **corrupting something and proving the gate fires**. A
test that re-runs the same code and asserts stability would pass even if the
gate were deleted.

| Requirement | Test |
|---|---|
| identical raw → identical canonical hash | `test_identical_raw_input_gives_identical_canonical_hash` |
| modified raw → hash mismatch | `test_modified_raw_input_changes_raw_and_canonical_hash` |
| changed adapter → adapter drift | `test_changed_adapter_behaviour_is_reported_as_adapter_drift`, plus a case where the author **forgot to bump the version** and is caught anyway |
| same seed → identical split | `test_same_seed_gives_identical_split_manifest` |
| altered split → split drift | `test_altered_split_is_reported_as_split_drift` (canonical hash unchanged, split hash changed) |
| labels cannot enter features | `test_labels_cannot_enter_the_model_matrix`, `test_model_matrix_raises_if_a_label_is_mislabelled_as_a_feature` |
| overlapping split ids fail | `test_overlapping_split_ids_fail_validation`, `test_incomplete_split_coverage_fails_validation` |
| missing dataset → explicit MISSING | `test_missing_dataset_produces_explicit_missing_state`, `test_cicids_runner_reports_blocked_when_data_absent` |
| Phase 0 drift gate still works | `test_freeze_baseline_exits_nonzero_on_injected_drift` (subprocess, asserts exit code 1) |
| baseline unaffected | `test_baseline_v1_is_unmodified_by_phase1` (constants transcribed from the docs, not generated by the code under test) |
| overlay cannot tamper | four rejection tests |

Two failures during development were fixed **in the code, not the tests**:

1. `validate_dataset` propagated the `AssertionError` from `model_matrix()`
   instead of reporting it — a validator must report, not explode.
2. `DatasetAdapter.build()` did not enforce availability, so a missing file
   surfaced as `FileNotFoundError` from pandas instead of `DatasetUnavailable`.
   Availability is now enforced in the base class.

---

## 10. Limitations

1. **CIC's transductive column selection is preserved, not fixed.** Documented
   in the adapter; addressing it belongs to a later phase as its own measured
   change.
2. **HAI excludes `train2`/`train3` by default** (additional attack-free
   periods) for memory. Declared in adapter config and therefore inside the
   canonical hash — not a hidden sample.
3. **No dataset has both timestamps and entities**, so no single dataset yet
   exercises temporal *and* graph modelling together. PRAHARÍ's own synthetic
   scenarios remain the only source with both.
4. **Two of three datasets are not redistributable.** Only HAI (CC BY-SA 4.0)
   may be shared. Reproduction requires each user to fetch from source.
5. **Mirrors are used for CIC and TON_IoT** because the canonical sources are
   gated. Explicitly documented, with raw hashes recorded — but a mirror is a
   weaker provenance root than an official download.
6. **`soar_coverage`, `audit_chain`, `mttd_scenario1` remain artifact-derived**
   (unchanged from Phase 0); they are now *labelled* as such rather than fixed.
7. **Scale and live-agent claims are still undeclared.** The evidence schema can
   now express the latter as a distribution; nothing populates it yet.

---

## 11. Reproduce

```bash
# 1. acquire (gitignored; hash-checked against the lock)
make datasets-fetch-all

# 2. what exists / what is missing
make datasets-status

# 3. canonicalize, fingerprint, validate (65 checks, determinism re-run)
make datasets-verify

# 4. the public benchmark through the adapter
make benchmark-cicids2017
#    -> macro 0.8452 · DDoS 0.9099 · PortScan 0.7805

# 5. every published claim, including the now-unblocked CIC one
make freeze-baseline
#    -> 28 matched, 0 drifted, 0 blocked

# 6. the gates
make test
#    -> 37 passed
```

---

## 12. Recommendation for Phase 2

The blueprint's order (§20 tasks 4→5) is GRU/LSTM **before** Transformer, and
that order should be restored — the earlier GNN spike jumped ahead to graph
models, so the sequence rungs (ablation rows A2/A4) are still missing.

Concretely:

1. **Use HAI as the primary sequence dataset.** It is the only acquired dataset
   with real timestamps, and its 1-second resolution was deliberately preserved
   for exactly this. TON_IoT and CIC cannot support sequence modelling — their
   distributions have no time column.
2. **Build per-entity temporal windows on top of `CanonicalDataset`** (§20 task
   3) rather than per-dataset code; the `TIMESTAMP` and `ENTITY` roles are
   already there to make this dataset-agnostic.
3. **Establish the A2 baseline honestly** — GRU/LSTM before any Transformer, and
   report if the simpler model wins.
4. **Add the temporal-split experiment as a NEW claim**, not a replacement for
   the historical stratified result; `splits.temporal` is ready.
5. **Keep `make freeze-baseline` green.** It is now a 28-claim contract; any
   Phase 2 change that moves a baseline number must be caught by it.
