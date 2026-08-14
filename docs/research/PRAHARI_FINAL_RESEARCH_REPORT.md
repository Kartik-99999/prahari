# PRAHARÍ SENTINEL — Final Research Report

**Phases 0–18 · 18 branches · `main` untouched throughout at `796adbf`**
**Release status: `RELEASE_CANDIDATE` · Architecture: `ARCHITECTURE_FROZEN`**
**REL-01 raised in Phase 17, RESOLVED in Phase 18.**

---

## 1. Executive summary

PRAHARÍ set out to improve a cybersecurity incident platform with deep learning. **The
evidence refused nearly every addition.** Temporal neural models, graph neural networks,
score fusion and anomaly-lift were each measured and each rejected — anomaly-lift was
actively *harmful*. What survived is a classical detector plus two small deterministic
assembly contracts.

The valuable findings were mostly **negative**, and the most valuable work was not
modelling at all: it was discovering that incident assembly had real transitive-boundary
defects, that an actor-based rule runs into an information-theoretic wall, and that an
attacker could make malicious evidence vanish entirely.

**Simpler deterministic mechanisms produced the strongest architecture.**

---

## 2. Original hypothesis

*Deep learning over the provenance graph will improve detection and incident quality.*
**Refuted.** Every neural and fusion variant was matched or beaten by a classical or
zero-parameter alternative under controls.

---

## 3. Methodology

Immutable baseline contract (`baseline_v1.yaml`, 28 claims) re-derived every phase.
Content-addressed datasets with four-layer fingerprints. Pre-registered hypotheses,
hash-locked. Declared-before-evaluation configuration. Random and degree-preserving
controls on every graph claim. Mutation testing on every guard. Negative results
published, never buried.

**`main` was never touched. `baseline_v1.yaml` never changed. freeze-baseline stayed
28/0/0 across all 17 phases.**

---

## 4–5. Baseline and datasets (Phases 0–1)

28 claims frozen and re-derivable; drift detection verified by injecting a false claim.
CIC-IDS-2017 reproduced bit-exactly; TON_IoT and HAI adapters added. Fingerprints
localise drift to raw / schema / canonical / split. A dataset that moves yields **"the
data changed"**, never a metric.

## 6. Temporal experiments (Phase 2) — **REJECTED**

MLP-AE, GRU, LSTM and Transformer evaluated under a shuffled-order ablation.
**Temporal ordering was unused**; classical IForest/ECOD beat every neural model. Torch
was kept an optional extra and never became a production dependency.

## 7. Graph experiments (Phases 3–4) — **REJECTED**

Topology helped in **one of four domains (OT only)**. The insider "GNN win" was
**reproducible with a random graph at better precision**. In OT a **zero-parameter graph
statistic beat the GCN**. The GCN was rejected.

## 8. Fusion experiments (Phases 5–7) — **REFUTED**

PRAHARÍ's anomaly-lift was the **weakest** operator tested, burying 69/87/100% of
malicious events below benign p99. Phase 6 proved fusion has **no incident-assembly
channel**: `assemble()` reads `fused_score` at exactly one line, so an identical event
set yields byte-identical incidents. Phase 7 tested fusion's founding claim directly:
**zero weak signals recovered in any scenario**, under three declared definitions; in OT
it *lost* three. **ΔTP = 0 at every coverage target.**

## 9–11. Incident assembly (Phases 8–10)

The assembler has **four** connectivity operations, and the temporal guards sit only on
the two pairwise ones. Both transitive closures were unbounded: on real data every
pairwise merge was legal (≤28 d) yet incidents spanned **69.7, 73.6 and 88.6 days**.
**C1 MAX_SPAN** — validating the *union* of a merge — removed every violation at **zero
fragmentation and zero recall cost**, and was **byte-identical on s1/s2/OT**.

Phase 9 traced the remaining merges to stage-1: 44 cross-campaign edges, **100% through
one shared database server**. Phase 10 found **no arm Pareto-dominates another**; the
choice is a policy decision, not an empirical one.

## 12–13. External validation and the corpus wall (Phases 11–12)

The **detector generalizes**: ROC-AUC 0.871, PR-AUC 0.346 against a 0.020 baseline
(**17× lift**) on the independent HAI HIL capture. **Calibration does not**: realised FPR
0.45×–1.33× of requested, and on a >55%-attack stream the fixed 10% budget caps recall at
~0.18 *regardless of detector quality*.

Assembly could not be externally validated at all. Phase 12 formalised why, and the
result is a perfectly orthogonal split:

> **Every independently-sourced corpus fails the assembly capabilities. Every corpus
> that satisfies them is TIER 0 synthetic.** `PUBLIC_INCIDENT_CORPUS_UNAVAILABLE`.

## 14. Pre-registered validation (Phase 13)

Hash-locked pre-registration executed over 25 scenarios × 3 arms with identical inputs.
H1–H5 supported, H6 not applicable. Two costs the hypotheses missed: C1's entire recall
loss was **one over-long campaign**, and E-ACTOR-INFRA split **one campaign carrying two
actors**.

## 15. The information limitation (Phase 14)

Phase 13's anecdote became a rate. Families B and C were built **deliberately adjacent** —
same shared host, same actors, differing only in whether those actors belong to one
campaign or several — and measured **structurally identical at the input**.

> E-ACTOR-INFRA emits one incident per compromised account for **every N ≥ 2** (wrong),
> and exactly M incidents for M campaigns sharing a host (right) — **on indistinguishable
> input**. No actor-only rule can do better. **It is under-specified, not buggy.**

Also a correction: C1's recall cost comes from **`MIN_EVENTS` stranding**, not duration.

## 16. Security validation (Phase 15)

2 265 invariant checks across 25 attacks × 5 targets × 3 arms: **zero structural
failures**. Determinism, label isolation, event integrity, MAX_SPAN and provenance all
held under attack.

> **But the system does not get confused under attack — it gets emptied.**

**SEC-01 (HIGH):** spacing events beyond both windows makes `MIN_EVENTS` discard **100%
of malicious evidence, under every arm including current production**. Two schema
defects were found and fixed: a whitespace-only `event_id`, and `float('inf')` becoming
an actor literally named `"inf"`.

## 17. Evidence retention (Phase 16) — **SEC-01 RESOLVED**

A **strictly additive** evidence layer drove `EVIDENCE_LOSS` **4 → 0** with a
`FALSE_LINKAGE` increase of **exactly 0**, leaving incident count, membership, recall and
MAX_SPAN **bit-identical**. The fix was not to loosen assembly; it was to stop throwing
the evidence away. **M2** (bounded queue) is preferred over M1 solely because **M1 has no
intrinsic storage bound**.

A prediction was corrected: the binding sparse-attack boundary is **`CAMPAIGN_WINDOW`
(30 d), not OP1 (48 h)** — OP3 reconnects singletons sharing a host — which makes the
attack *costlier* than Phase 15 implied.

## 18. Final architecture (Phase 17)

See [`../architecture/PRAHARI_ARCHITECTURE_FREEZE.md`](../architecture/PRAHARI_ARCHITECTURE_FREEZE.md).
`UEBA → selection → C1 assembly → incidents → scoring → analyst → SOAR`, with M2 in
parallel. Fusion, GNN, temporal DL OFF; anomaly-lift RETIRED; E-ACTOR-INFRA OFF.

**Phase 17's audit found the shipped code does not match that recommendation** — see §21.

---

## 19. What worked

Classical unsupervised UEBA (only externally-validated component) · **C1 MAX_SPAN** ·
**M2 evidence retention** · deterministic, order-invariant, provenance-traceable assembly ·
the fingerprinted dataset layer · pre-registration · mutation testing · random and
degree-preserving controls, which caught more false claims than any other single device.

## 20. What failed / was rejected

| component | verdict |
|---|---|
| MLP-AE, GRU, LSTM, Transformer | temporal ordering unused |
| GCN | beaten by a zero-parameter statistic; random graph reproduced the "win" |
| Fusion (all operators) | zero weak signals recovered; no assembly channel; ΔTP = 0 |
| **Anomaly-lift** | **harmful** — buries most malicious events |
| Fixed 10% percentile operating point | does not transfer across prevalence |
| E-ACTOR-INFRA (default-on) | information-theoretically ambiguous |

## 21. What remains unverified or blocked

`C1 external generalization` · `E-ACTOR-INFRA generalization` · `OT topology
generalization` — all **UNVERIFIED**. `Independent incident-assembly validation` —
**BLOCKED**. `baseline-v2` — **NOT_JUSTIFIED**.

**REL-01 (HIGH) — raised Phase 17, RESOLVED Phase 18.** `services/graph/incidents.py`
selected events on `fused_score` (anomaly-lift) while Phases 8–16 validated assembly on
the raw UEBA score: **the validated configuration was not the shipped configuration.**
Phase 17 refused to fix it mid-freeze; Phase 18 fixed it as a declared change with its own
regression. See §26.

**P15-NONDET-01 (LOW, open).** Phase 18's security regression found that the
`D_remove_half` attack drops events via `hash(event_id) % 2`; Python salts string hashes
per process, so that one attack is not reproducible run-to-run. It affects **no**
invariant (2265 checks, 0 failures, both runs) and is unrelated to the selector change.
Documented, not patched during a reconciliation phase.

## 22–23. Threat model and limitations

See [`../security/THREAT_MODEL.md`](../security/THREAT_MODEL.md). Entity and actor values
are unauthenticated; any rule keyed on them inherits that boundary. Graph density is
quadratic and effectively uncapped (SEC-04). All assembly evidence is TIER 0. Tested
maximum is **10 000 events / 5.76 GB**; 100k and 1M are `PERFORMANCE_TEST_UNAVAILABLE`.

## 24. Reproducibility

[`../REPRODUCIBILITY.md`](../REPRODUCIBILITY.md). `make freeze-baseline` → **28 matched /
0 drifted / 0 blocked**, unchanged across all 17 phases.

---

## 25. Final claim matrix

| claim | evidence | tier | status | scope | limitation | production implication |
|---|---|---|---|---|---|---|
| Detector reproducibility | Phase 0, 28 claims | – | **SUPPORTED** | repo | – | ship |
| Detector generalization | HAI ROC 0.871, 17× PR lift | **TIER 1** | **SUPPORTED** | one OT HIL capture | no TIER 3 data | ship |
| Calibration transfer | Phase 11 | TIER 2 | **REFUTED** | CIC, HAI | – | set operating point locally |
| Deterministic assembly | Phases 8–16 | TIER 0 | **SUPPORTED** | synthetic | – | ship |
| Label isolation | Phases 12–16 | TIER 0 | **SUPPORTED** | all | – | ship |
| Provenance / audit | Phase 15 | TIER 0 | **SUPPORTED** | all | – | ship |
| MAX_SPAN enforcement | Phases 8, 15, 16 | TIER 0 | **SUPPORTED** | all | – | ship (C1 ON) |
| C1 temporal integrity | Phase 8 | TIER 0 | **SUPPORTED** | synthetic | `MIN_EVENTS` stranding | ship with M2 |
| C1 external generalization | – | – | **UNVERIFIED** | – | no corpus | do not claim |
| Shared-infra separation | Phases 9–10 | TIER 0 | **SUPPORTED** | synthetic | – | opt-in only |
| E-ACTOR-INFRA multi-actor safety | Phase 14 | TIER 0 | **REFUTED** | synthetic | information limit | keep OFF |
| E-ACTOR-INFRA generalization | – | – | **UNVERIFIED** | – | no actor corpus | keep OFF |
| Sparse evidence retention | Phase 16 | TIER 0 | **SUPPORTED** | synthetic | bounds not optimised | ship M2 |
| Adversarial determinism | Phase 15 | TIER 0 | **SUPPORTED** | 2 265 checks | – | ship |
| Security invariants S1–S16 | Phases 15–16 | TIER 0 | **SUPPORTED** | all | – | ship |
| Fusion benefit | Phases 5–7 | TIER 0 | **REFUTED** | all | – | OFF |
| Anomaly-lift benefit | Phase 5 | TIER 0 | **REFUTED** | all | – | RETIRE (**see REL-01**) |
| Temporal DL benefit | Phase 2 | TIER 0 | **REFUTED** | 3 datasets | – | OFF |
| GNN production benefit | Phases 3–4 | TIER 0 | **REFUTED** | 4 domains | – | OFF |
| OT topology generalization | – | – | **UNVERIFIED** | – | HAI has no entities | do not claim |
| Independent assembly validation | Phases 11–14 | – | **BLOCKED** | – | no corpus exists | do not claim |
| **baseline-v2** | – | – | **NOT_JUSTIFIED** | – | needs external validation | do not promote |

**TIER 0 controlled evidence is never described as generalization.**

---

## 26. Phase 18 — REL-01 production-path reconciliation

Phase 17's freeze ended on an uncomfortable discovery: the shipped code selected
candidate events with a mechanism the project's own evidence had refuted. Phase 18
existed only to close that gap — no new research, no retuning, no new architecture.

**The change.** Production selects with `incidents.select_candidates()`: the raw UEBA
percentile rank at the **unchanged** TAU of 0.90, byte-for-byte the research operator
`F_ueba_only`. Assembly's merging and scoring are untouched — only how the candidate set
arrives. Evaluators that deliberately measure the fusion arm now pass their event set
explicitly, so each call site declares its own selector and every historical number is
preserved exactly.

**No fallback.** The selector raises `CandidateSelectionUnavailable` rather than reverting
to `fused_score`. A fallback would reinstate a refuted component precisely when nobody is
watching.

**What was proven, rather than asserted:**

| check | result |
|---|---|
| frozen regression, 8 corpora | event sets identical; incidents **byte-identical** |
| fusion reachability (symbol-level) | **unreachable** from both production entry points |
| negative control | the analyser still finds `run_fusion` from all 3 evaluators |
| mutation control | reintroducing `fused_score` makes the audit refuse the config |
| security regression | 2265 invariant checks, **0** failures |
| baseline | 28 matched / 0 drifted / 0 blocked |

Module-level reachability was deliberately **not** treated as sufficient: `incidents.py`
legitimately imports `fuse.py` for graph construction, so "incidents imports fuse" was
true before and after and proves nothing. The proof is at symbol level.

**Documentation was reconciled, not laundered.** README, `TECHNICAL_DESIGN.md`,
`ARCHITECTURE.md` and `EXECUTIVE_SUMMARY.md` now state that anomaly-lift was evaluated and
rejected; `SUBMISSION.md` keeps its original text under a status banner. The scenario-1
"4/4 recovered" measurement is not withdrawn — what was withdrawn is the inference that it
generalised.

## 27. Closing

The honest result is not that AI improved a security platform. It is that **a
disciplined evaluation programme removed almost every sophisticated component and left
something smaller, deterministic, auditable and defensible** — while naming precisely
what it still cannot claim.

The last thing the programme found was that the code still shipped the one mechanism the
evidence had rejected. That was written down before it was fixed, and then fixed with a
regression rather than a hope.

**PRAHARÍ SENTINEL — RELEASE CANDIDATE.** Not universally validated production software:
the claim matrix above, and every limitation in it, stands unchanged.
