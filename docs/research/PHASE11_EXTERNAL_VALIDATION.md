# SENTINEL Phase 11 — Independent External Validation

**Branch** `sentinel-phase11-external-validation` (from `sentinel-phase10-assembly-v2-validation` @ `367d713`)
**Status** complete · **59 new tests** · `make freeze-baseline` = **28 matched, 0 drifted, 0 blocked**
**New AI** none. Configuration frozen and hashed *before* evaluation
(`frozen_config_sha256 = 846151bf6238c2ca…`), and a test asserts the live config still
matches it.

Plan: [`PHASE11_PLAN.md`](PHASE11_PLAN.md).

---

## 1. Headline

> **The assembly half of PRAHARÍ cannot be externally validated with the available
> corpus, and the detector half can.**
>
> **Calibration does not transfer.** The frozen 10% alert budget behaves completely
> differently on external data — on CIC-IDS-2017 it caps recall at ~0.18 by construction,
> irrespective of detector quality.

Neither statement is a workaround. Both are derived mechanically and both are recorded
as limits on what PRAHARÍ may claim.

---

## 2. Provenance and independence (TABLES 1–2)

All four datasets verified `AVAILABLE_MATCHED` against
`experiments/datasets/fingerprints.lock.json` — raw, canonical and split SHA-256 all
re-checked at run time.

| dataset | tier | rows | timestamp | entity | endpoint | **actor** | label | campaign id |
|---|---|---|---|---|---|---|---|---|
| `cicids2017.ddos` | EXTERNAL_IT | 80 000 | ✗ | ✗ | ✗ | **✗** | ✓ | ✗ |
| `cicids2017.portscan` | EXTERNAL_IT | 80 000 | ✗ | ✗ | ✗ | **✗** | ✓ | ✗ |
| `ton_iot.network` | EXTERNAL_IT | 211 043 | ✗ | ✗ | ✓ | **✗** | ✓ | ✗ |
| `hai.21_03` | **EXTERNAL_OT** | 618 006 | ✓ | ✗ | ✗ | **✗** | ✓ | ✗ |

PRAHARÍ's own `ot` scenario is classified **IN_DOMAIN**, never EXTERNAL_OT. A dataset
from the same generator is not independent validation.

---

## 3. Why assembly cannot be validated (TABLES 6, 7, 15)

PRAHARÍ's assembly is a structural pipeline, not a scorer. Each stage needs fields:

| capability | needs | verdict on all four datasets |
|---|---|---|
| similarity graph (OP1/OP2) | timestamps **and** entities | **UNAVAILABLE** |
| C1 MAX_SPAN | timestamps + components | **UNAVAILABLE** |
| E-ACTOR-INFRA | **actor identity** | **UNAVAILABLE** |
| campaign metrics | campaign ids | **UNAVAILABLE** |

Per-dataset reasons, machine-generated:

- **CIC (both subsets)** — "neither timestamps nor entities". The `MachineLearningCSV`
  release begins at `Destination Port`; grepping its header for
  `time|source|src|ip|flow id|user` returns nothing.
- **TON_IoT** — "entities present but NO timestamp, and every edge requires |dt| ≤ WINDOW".
  Its 44 columns include `src_ip`/`dst_ip`; the only "user" match is `http_user_agent`,
  a browser string.
- **HAI** — "timestamps present but NO entity of any kind, so no shared-entity edge can
  ever be formed".

**No external dataset declares an actor field at all**, so E-ACTOR-INFRA's premise —
*two different people sharing infrastructure* — is not even expressible.

**16 capability failures, all class F5 (schema/entity incompatibility).** F5 is a
**corpus limitation, not a PRAHARÍ defect**, and the writeup preserves that distinction.

> **`EXTERNAL_ASSEMBLY_VALIDATION_UNAVAILABLE`**

Manufacturing timestamps from row order, or treating `src_ip` as an actor, would
fabricate exactly the fields Phase 1 forbade inventing.

---

## 4. External detector results (TABLE 4)

| dataset | events | malicious | prevalence | ROC-AUC | PR-AUC | PR baseline | lift |
|---|---|---|---|---|---|---|---|
| `cicids2017.ddos` | 20 001 | 11 343 | 0.5671 | **0.9099** | 0.8450 | 0.5671 | 1.5× |
| `cicids2017.portscan` | 20 001 | 11 096 | 0.5548 | **0.7805** | 0.6875 | 0.5548 | 1.2× |
| `ton_iot.network` | — | — | — | **BLOCKED (F5)** | | | |
| `hai.21_03` | 240 003 | 4 869 | 0.0203 | **0.8709** | 0.3462 | 0.0203 | **17.1×** |

The CIC figures reproduce the frozen baseline claims (`ddos_roc_auc` 0.9100,
`portscan_roc_auc` 0.7810) — a re-derivation gate, not a new result.

**TON_IoT is BLOCKED at the detector level too**: the frozen unsupervised protocol needs
a numeric model matrix and the adapter declares feature columns it does not encode
(`could not convert string to float: 'tcp'`). Recorded as **F5** with its exact cause
rather than rescued — choosing an encoding after seeing external data is precisely the
test-time selection §R forbids.

---

## 5. Calibration transfer (TABLE 11) — the decisive external test

PRAHARÍ selects the top 10% by percentile rank. The budget transfers perfectly
(realised = requested = 0.100 everywhere). **Its consequences do not.**

| dataset | prevalence | requested FPR | **actual FPR** | ratio | precision | recall | **recall ceiling** |
|---|---|---|---|---|---|---|---|
| `cicids2017.ddos` | 0.5671 | 0.100 | **0.0446** | 0.45× | 0.807 | 0.142 | **0.176** |
| `cicids2017.portscan` | 0.5548 | 0.100 | **0.1328** | 1.33× | 0.409 | 0.074 | **0.180** |
| `hai.21_03` | 0.0203 | 0.100 | **0.0886** | 0.89× | 0.133 | 0.653 | 1.000 |

**Realised FPR ranges from 0.45× to 1.33× of the requested value** — the operating point
is not portable.

Worse, on both CIC subsets the **budget is smaller than the malicious population**: with
>55% of events malicious, reviewing 10% of the stream cannot exceed ~0.18 recall
*no matter how good the detector is*. ROC-AUC 0.91 with recall 0.14 is not a detector
failure; it is a **budget failure**, and ROC-AUC alone would have hidden it entirely.

---

## 6. Prevalence shift (TABLE 9) — separating two different failures

Re-running the frozen budget at declared prevalences (down-sampling one class only; no
event relabelled or duplicated; original always kept):

| dataset | prevalence | precision | recall |
|---|---|---|---|
| ddos | 0.5671 (native) | 0.807 | 0.142 |
| ddos | 0.10 | 0.381 | 0.382 |
| **ddos** | **0.01** | 0.087 | **0.874** |
| portscan | 0.5548 (native) | 0.409 | 0.074 |
| **portscan** | **0.01** | 0.001 | **0.011** |
| hai | 0.0203 (native) | 0.133 | 0.653 |
| hai | 0.25 | **0.916** | 0.367 |

This disaggregation matters:

- **DDoS is budget-limited, not detector-limited.** At a realistic 1% prevalence the same
  frozen detector reaches **0.874 recall**. → **F6 calibration**, not F1.
- **PortScan is a genuine detector failure.** At 1% prevalence recall collapses to
  **0.011** and precision to 0.001. No budget fixes that. → **F1 detector**.
- **HAI behaves correctly** across the whole sweep, precision rising monotonically with
  prevalence to 0.916.

Collapsing these into "model performance" would have hidden that two of the three are
different problems with different owners.

---

## 7. Telemetry masking (TABLE 10)

Uniform, label-independent, 5 seeds. Malicious mask rate tracks the requested fraction
(≤0.001 deviation), so no bias is introduced.

| dataset | mask | recall mean ± SD |
|---|---|---|
| ddos | 0.05 → 0.50 | 0.135 ± 0.000 → 0.071 ± 0.001 |
| portscan | 0.05 → 0.50 | 0.070 ± 0.000 → 0.038 ± 0.001 |
| hai | 0.05 → 0.50 | 0.620 ± 0.001 → 0.325 ± 0.004 |

Degradation is **linear in the visible fraction** across all three — a hidden event is
simply lost, exactly as Phase 7 found in-domain. Variance across seeds is negligible.

---

## 8. Independent OT (TABLE 14) — a split verdict

`hai.21_03` is a genuine independent OT capture (HIL plant), not PRAHARÍ's generator.

- **DETECTOR: PASSES.** ROC-AUC 0.871, PR-AUC 0.346 against a 0.020 baseline —
  a **17× lift** — and 0.653 recall at the frozen budget on real plant data.
- **TOPOLOGY: `INDEPENDENT_OT_TOPOLOGY_VALIDATION_UNAVAILABLE`.** HAI declares no
  entities, so PRAHARÍ's graph cannot be constructed on it.

**The Phase 4/5/7 OT topology benefit therefore remains externally unverified.**
Substituting PRAHARÍ's own `ot` scenario and calling it independent was refused.

---

## 9. Generalization matrix (TABLE 16)

| claim | in-domain | external | shifted | cross-domain |
|---|---|---|---|---|
| detector | PASS | **PASS** (HAI, DDoS) / **FAIL** (PortScan) | PASS | UNAVAILABLE |
| calibration | PASS | **FAIL** | **FAIL** | UNAVAILABLE |
| C1 MAX_SPAN | PASS | UNAVAILABLE | UNAVAILABLE | UNAVAILABLE |
| E-ACTOR-INFRA | PASS | UNAVAILABLE | UNAVAILABLE | UNAVAILABLE |
| current assembly | PASS | UNAVAILABLE | UNAVAILABLE | UNAVAILABLE |
| OT topology | PASS | UNAVAILABLE | UNAVAILABLE | UNAVAILABLE |

**UNAVAILABLE is not a pass and not a refutation** — it means the corpus cannot pose the
question.

---

## 10. Required conclusions

1. **Does C1 generalize?** **Unknown.** UNAVAILABLE externally — untested, not refuted.
2. **Does C1 introduce external fragmentation?** Unmeasurable for the same reason.
3. **Does E-ACTOR-INFRA generalize?** **Unknown, and it is inapplicable to every
   external dataset** — none carries an actor field.
4. **Where is it unsafe/unavailable?** UNAVAILABLE on all four; it must never be enabled
   on a corpus without reliable actor identity, which is exactly the fail-open case.
5. **Does no-fusion remain competitive?** Yes — nothing external argues for fusion, and
   fusion was already falsified in Phases 5–7.
6. **Does calibration transfer?** **No.** Realised FPR 0.45×–1.33× of requested, and the
   budget caps recall at 0.18 on both CIC subsets.
7. **Prevalence shift?** Separates DDoS (budget-limited, recovers to 0.874 recall at 1%)
   from PortScan (genuine detector failure, 0.011 recall at 1%).
8. **Telemetry loss?** Linear degradation, negligible seed variance.
9. **Entity-degree shift?** UNAVAILABLE as an assembly test — degree reaches PRAHARÍ only
   through a similarity graph that needs absent timestamps.
10. **Cross-domain?** UNAVAILABLE — CIC flow features and HAI sensor channels are not
    comparable representations.
11. **Independent OT?** **Detector yes, topology UNAVAILABLE.**
12. **Detector vs assembly failures?** F1 PortScan detector; F6 CIC calibration;
    F5 ×16 corpus schema; **zero F3 assembly failures observed, because assembly was
    never exercisable.**
13. **Is Assembly-v2 production-ready?** **No — externally unvalidated.**
14. **What may be claimed publicly?** §11.
15. **What must remain unverified?** §11.
16. **Is baseline-v2 justified?** **Not yet.** C1 is in-domain-proven and externally
    untested; promoting it to a baseline would overstate the evidence.
17. **Minimum sufficient production architecture?**
    `UEBA → event selection → C1-bounded assembly → incident scoring → evidence`, with
    E-ACTOR-INFRA opt-in and **an operating point set from local prevalence, not a fixed
    percentile**.
18. **Research-only?** Fusion, GNN, temporal DL, anomaly-lift, OT topology, and — after
    this phase — **every assembly claim outside PRAHARÍ's own scenarios**.

---

## 11. What PRAHARÍ may and may not claim

**Defensible now**
- The unsupervised detector transfers to independent data: **ROC-AUC 0.871 / 17× PR lift
  on a real OT plant capture (HAI 21.03)** and 0.910 on CIC-IDS-2017 DDoS.
- Degradation under telemetry loss is linear and seed-stable.
- In-domain: C1 removes every transitive temporal violation at no recall or
  fragmentation cost; E-ACTOR-INFRA cuts contamination 22–84%.
- Fusion, GNNs, temporal DL and anomaly-lift are rejected on measured evidence.

**Must be stated as unverified**
- That C1 or E-ACTOR-INFRA generalize beyond PRAHARÍ's scenarios.
- Any incident-level claim (purity, contamination, campaign separation) outside the
  in-domain corpus.
- Any general OT **topology** claim.
- That the fixed 10% percentile budget is appropriate anywhere but the scenarios it was
  set on. **Externally it is demonstrably not.**

---

## 12. Remaining blockers

1. **Calibration is a production blocker (OUTCOME G).** A fixed percentile budget cannot
   be the operating point on a stream of unknown prevalence. Needs a prevalence-aware or
   FPR-targeted threshold — designed and selected on development data, never on a test
   set.
2. **No external corpus can validate assembly.** Doing so requires event-level telemetry
   with timestamps, entities, actors and campaign labels — an incident-response corpus,
   not a flow/IDS benchmark.
3. **TON_IoT is not consumable** by the frozen protocol; its adapter declares
   unencoded categorical features. A declared, pre-registered encoding would unblock it.
4. **PortScan detector failure** is unexplained and warrants root-cause work.
5. **The OT topology claim needs an independent OT capture with entity structure**;
   HAI does not have one.

---

## 13. Artifacts, code, reproduction

| path | contents |
|---|---|
| `experiments/phase11/phase11_selection_manifest.json` | frozen config + hash |
| `experiments/phase11/compatibility.json` | TABLES 1, 2, 6, 7, 15 |
| `experiments/phase11/detection.json` | TABLES 4, 9, 10, 11 |
| `experiments/phase11/regression.json` | TABLE 3 |
| `packages/research/validation/{compatibility,calibration}.py` | gating + calibration |
| `scripts/phase11_{experiment,report}.py` | runners, TABLES 1–16 |
| `tests/test_phase11_external_validation.py` | 59 gates |

```bash
make phase11-declare   # MUST run first — freezes and hashes the configuration
make phase11-compat phase11-detect phase11-regress
make phase11-report
make freeze-baseline   # 28 matched, 0 drifted, 0 blocked
```

## 14. Verification status

| check | result |
|---|---|
| Phase 11 gates | **59 passed** |
| dataset fingerprints | **all AVAILABLE_MATCHED** |
| frozen config unchanged by evaluation | **asserted by test** |
| `freeze-baseline` | **28 matched, 0 drifted, 0 blocked** |
| `baseline_v1.yaml` | untouched |
| `services/`, `packages/datasets/` | **unmodified** |
| new AI / fusion / tuning on test data | none |
