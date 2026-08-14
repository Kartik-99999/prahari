# PRAHARÍ — Reproducibility Guide

Everything below is reproducible from the repository. Where a result cannot be
reproduced because the data does not exist, that is stated rather than worked around.

## 1. Install

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e .                 # core: NO torch, NO GPU
pip install -e '.[research]'     # optional: torch, for Phase 2-4 replication ONLY
```

`torch` is a **research extra**. No module under `services/` imports it, and Phase 17's
audit verifies that mechanically.

## 2. Datasets

`make dataset-cicids2017` (and see `data/README.md`) fetch the public corpora. Nothing
is redistributed from this repository.

| dataset | tier | supports |
|---|---|---|
| CIC-IDS-2017 (DDoS, PortScan) | TIER 2 | detector evaluation only |
| TON_IoT network | TIER 2 | blocked: unencoded categoricals |
| HAI 21.03 | TIER 1 | detector evaluation on independent OT |
| PRAHARÍ scenarios · Phase 12 synthetic IR | TIER 0 | assembly research only |

## 3. Verify fingerprints

```bash
python scripts/datasets_cli.py status     # per-dataset raw/canonical/split sha256
```

A dataset that does not match its lock is reported as a **data change, not a model
result**, and the runner refuses to emit a metric for it.

## 4. Reproduce the baseline (fast, authoritative)

```bash
make freeze-baseline      # expect: 28 matched / 0 drifted / 0 blocked
```

This re-derives every published claim and exits non-zero on drift.

## 5. Reproduce the research phases

Immutable manifests under `experiments/phase*/` record every result. Re-running is
optional; verifying is cheap:

```bash
python scripts/phase17_freeze.py regression   # artefacts + pre-registration hashes
```

Full re-runs (expensive): `make phase7-all` … `make phase16-all`. Each phase's
`*_report.py` regenerates its tables from the stored artefacts without recomputation.

**Pre-registrations are hash-locked.** `phase13_preregistration.yaml` and
`phase16_preregistration.yaml` must match their locks; the runners refuse to execute if
they do not. Amendments are new files, never edits.

## 6. Tests

```bash
pytest tests/ -q                              # full suite, ~5.5 min
pytest tests/test_phase15_security.py -q      # security only, seconds
```

## 7. Security validation

```bash
make phase15-all      # 25 attacks x 5 targets x 3 arms + mutation testing
make phase16-all      # SEC-01 reproduction + evidence retention
```

Phase 15 asserts its own guards fire on deliberately corrupted implementations; an
invariant that has never failed is not evidence.

## 8. Reproduce the production configuration

```bash
python scripts/phase17_freeze.py config    # hash + verify against live code
python scripts/phase17_freeze.py status    # release verdict
```

`config` fails if the declared parameters drift from `services/`.

## 9. Check speeds

| check | cost |
|---|---|
| **fast** — `freeze-baseline`, `phase17 regression/config/status` | seconds |
| **standard** — `pytest tests/ -q` | ~5.5 min |
| **security** — `phase15-all`, `phase16-all` | minutes |
| **research-only** — `phase2`–`phase4` (needs `[research]` + torch) | long |
