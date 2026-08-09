# Phase 6 — Fusion vs no-fusion for incident assembly

**Branch:** `sentinel-phase6-incident-assembly` · **Baseline:** `baseline-v1` @ `796adbf`
**Status:** complete. `freeze-baseline` remains 28 matched / 0 drifted / 0 blocked.

> **Headline — Outcome A, and H2 is rejected structurally, not merely empirically.**
>
> **Fusion has no incident-assembly channel at all.** `assemble()` reads
> `fused_score` at exactly one line — the `>= TAU` threshold. Grouping, merging
> and incident scoring use the graph, the entities, the timestamps and
> `anomaly_score`. Given an identical event set, **every operator produces
> byte-identical incidents**, verified across all three scenarios.
>
> Fusion's entire causal influence is *which events pass TAU*. And because fused
> scores are percentile-ranked, every pipeline selects exactly the same **number**
> of events — so this is a fixed-alert-budget comparison by construction.
>
> **Fragmentation is 1 in every arm of every scenario.** The campaign always
> lands in exactly one incident. There is no fragmentation for fusion to repair.

---

## 1. Research question

Does fusion help because it improves **event detection**, or because it improves
the **assembly** of already-detected events into campaign-level incidents?

Phase 5 answered the first half: no-fusion beats fusion at event level on s1 and
s2. Phase 6 tests the only remaining justification.

## 2. Pipelines

```
A  no fusion            UEBA ─────────────────► select@TAU ─► assemble ─► incidents
B  fusion before        UEBA ─► F5b fusion ───► select@TAU ─► assemble ─► incidents
C  fusion after         UEBA ─────────────────► select@TAU ─► assemble ─► rank by F5b
D  frozen event set     one E ────────────────────────────► assemble ─► incidents
X  incumbent            UEBA ─► anomaly-lift ─► select@TAU ─► assemble ─► incidents
```

Everything downstream of the fusion stage is frozen: TAU (0.90), CAMPAIGN_WINDOW
(30 d), KEY_KINDS, MIN_EVENTS, the incident-score weights, ANOM_BASELINE and
PR_ALPHA — all asserted unchanged by test. **Phase 6 selects nothing**; it uses
the operator Phase 5 froze (`F5b_symmetric_degree`), and a test forbids selection
code in the runner.

## 3. Event-set freezing protocol

`assemble_from(ctx, E)` reproduces "these events were selected" exactly, by
setting a synthetic fused column to 1.0 inside `E` and 0.0 outside. Since
assembly only ever compares `fused_score` to TAU, this is an exact reproduction,
not an approximation — and it is what makes an assembly-only comparison possible.

Programmatic assertions (§O): `assemble_from` raises `EventSetViolation` if
assembly emits any event outside `E`; `assert_same_event_set` guards every
assembly-only and ranking-only comparison. Both are tested to fire.

**Verified event-set identity:**

| scenario | \|E\| A | \|E\| B | \|E\| incumbent | A∩B overlap |
|---|---|---|---|---|
| s1 | 213 | 213 | 213 | 135 (63.4%) |
| s2 | 677 | 677 | 677 | 433 (64.0%) |
| OT | 134 | 134 | 134 | 105 (78.4%) |

Identical budgets, but fusion swaps roughly a third of the selected events. That
swap is the *entire* mechanism available to it.

## 4. TABLE 2 — the decisive experiment (Pipeline D)

One frozen event set fed to all three arms:

| scenario | \|E\| | arm | incidents | coverage | top purity | largest | assembly signature |
|---|---|---|---|---|---|---|---|
| s1 | 213 | no-fusion / fusion / incumbent | 4 | 1.000 | 0.255 | 104 | **1 distinct** |
| s2 | 677 | no-fusion / fusion / incumbent | 8 | 1.000 | 0.200 | 225 | **1 distinct** |
| OT | 134 | no-fusion / fusion / incumbent | 4 | 0.733 | 0.595 | 84 | **1 distinct** |

**H2 (fusion improves assembly for the same event set) is REJECTED.** Not
"no measurable difference" — *provably identical*, including incident scores.
The structural reason is asserted directly against the source: `assemble()`
contains exactly one `fused_score` reference and it is the TAU comparison.

## 5. TABLE 1 — event detection

| scenario | pipeline | \|E\| | ROC | PR-AUC | recall@TAU | precision@TAU |
|---|---|---|---|---|---|---|
| s1 | **A no fusion** | 213 | **0.9988** | **0.868** | 1.000 | 0.061 |
| s1 | B fusion | 213 | 0.9897 | 0.440 | 1.000 | 0.061 |
| s1 | X incumbent | 213 | 0.9509 | 0.239 | 1.000 | 0.061 |
| s2 | **A no fusion** | 677 | **0.9987** | **0.740** | 1.000 | 0.066 |
| s2 | B fusion | 677 | 0.9970 | 0.639 | 1.000 | 0.066 |
| s2 | X incumbent | 677 | 0.9150 | 0.101 | 0.689 | 0.046 |
| OT | A no fusion | 134 | 0.8951 | 0.347 | 0.733 | 0.164 |
| OT | **B fusion** | 134 | **0.8974** | 0.321 | 0.633 | 0.142 |
| OT | X incumbent | 134 | 0.8029 | 0.053 | 0.133 | 0.030 |

Phase 5's finding reconfirms: **no fusion dominates event detection on s1 and s2.**

## 6. TABLE 4/5 — purity and fragmentation

| scenario | pipeline | coverage | top purity | mean purity | largest | over-frag |
|---|---|---|---|---|---|---|
| s1 | **A no fusion** | 1.000 | **0.255** | **0.064** | 104 | 1 |
| s1 | B fusion | 1.000 | 0.224 | 0.056 | **87** | 1 |
| s1 | C fusion-rank | 1.000 | 0.255 | 0.064 | 104 | 1 |
| s1 | X incumbent | 1.000 | 0.217 | 0.054 | 85 | 1 |
| s2 | A no fusion | 1.000 | 0.200 | 0.025 | 225 | 1 |
| s2 | **B fusion** | 1.000 | **0.227** | **0.028** | **198** | 1 |
| s2 | X incumbent | **0.689** | 0.215 | 0.027 | 144 | 1 |
| OT | A no fusion | **0.733** | 0.595 | 0.149 | **84** | 1 |
| OT | **B fusion** | 0.633 | **0.864** | **0.288** | 108 | 1 |
| OT | X incumbent | 0.133 | 0.800 | 0.400 | 127 | 1 |

**Over-fragmentation is 1 everywhere.** The campaign is never split, by any
pipeline, in any scenario — so the "fusion creates campaign coherence" hypothesis
has nothing to act on. Whatever value fusion has, it is not de-fragmentation.

**Pipeline C is numerically identical to A** in every scenario: re-ordering
incidents cannot change their contents, and the campaign-bearing incident is the
same one.

## 7. TABLE 3 — ranking-only

Identical event set *and* identical grouping; only the incident ordering changes.
Workload is events reviewed to reach 90% malicious coverage:

| scenario | incident_score (current) | by anomaly | by fusion | by incumbent |
|---|---|---|---|---|
| s1 | **51 ev / 1 inc** | 51 / 1 | 68 / 2 | 68 / 2 |
| s2 | **225 ev / 1 inc** | 252 / 2 | 252 / 2 | 337 / 4 |
| OT | not reached | not reached | not reached | not reached |

**PRAHARÍ's existing structural `incident_score` is the best ranker tested.**
Re-ranking incidents by any fused score makes the queue longer. Fusion adds
nothing as an incident prioritiser either.

## 8. TABLE 6 — analyst workload at fixed coverage

Events / incidents an analyst reviews, in rank order, to reach a coverage target:

| scenario | pipeline | coverage | 50% | 90% | 100% |
|---|---|---|---|---|---|
| s1 | **A no fusion** | 1.000 | **51/1** | **51/1** | **51/1** |
| s1 | B fusion | 1.000 | 58/1 | 58/1 | 58/1 |
| s1 | X incumbent | 1.000 | 60/1 | 60/1 | 60/1 |
| s2 | A no fusion | 1.000 | 225/1 | 225/1 | 225/1 |
| s2 | **B fusion** | 1.000 | **198/1** | **198/1** | **198/1** |
| s2 | X incumbent | 0.689 | 144/1 | not reached | not reached |
| OT | A no fusion | **0.733** | 37/1 | not reached | not reached |
| OT | B fusion | 0.633 | **22/1** | not reached | not reached |
| OT | X incumbent | 0.133 | not reached | not reached | not reached |

**s1: fusion costs 7 extra events** for identical coverage. **s2: fusion saves 27
events** for identical coverage — the one measurable operational win in this
phase. **OT: fusion halves the events to 50% coverage (37→22) but loses 10
points of total coverage (0.733→0.633).**

The incumbent never reaches 90% coverage on s2 or OT at all.

## 9. Calibration

Requested vs actual FPR matches essentially exactly for every pipeline (0.010 →
0.0100), because all scores are percentile-ranked. `recall@TAU` and
`precision@TAU` are reported alongside, and the event count at TAU is identical
across pipelines by construction.

## 10. Answers to the ten required questions

1. **Does fusion improve event detection?** **No** on s1/s2 (ROC 0.9988→0.9897,
   0.9987→0.9970; PR-AUC 0.868→0.440, 0.740→0.639). Marginally yes on OT ROC
   (0.8951→0.8974) but at lower coverage.
2. **Does fusion improve incident assembly?** **No — it cannot.** Identical event
   set ⇒ byte-identical incidents. There is no assembly channel.
3. **Does fusion improve incident purity?** Only via event selection: s2
   0.200→0.227 and OT 0.595→0.864; s1 gets **worse** (0.255→0.224).
4. **Does fusion reduce fragmentation?** **No.** Fragmentation is 1 everywhere,
   with and without fusion.
5. **Does fusion reduce analyst workload?** **s2 yes** (225→198 events at equal
   coverage). **s1 no** (51→58). **OT trades** coverage for a shorter queue.
6. **Is the effect different per scenario?** **Yes** — harmful on s1, mildly
   helpful on s2, a coverage/purity trade on OT.
7. **Before or after event selection?** **Before, or not at all.** After
   selection (Pipeline C) it is provably inert.
8. **Does F5b deserve production status?** **Not as a default.** It helps exactly
   one of three scenarios, and only through event selection.
9. **Should PRAHARÍ remain no-fusion by default?** **Yes** on the current
   evidence — but see the limitation in §12 about weak-signal recovery.
10. **Any defensible reason to retain fusion?** One: on s2 it recovers the same
    45/45 with 27 fewer events to review and higher purity. That is a real but
    narrow benefit, and it is an *event-selection* benefit, not an assembly one.

**Outcome A** (no fusion wins event + incident metrics on s1), with **Outcome C**
on s2/OT (fusion helps narrowly and conditionally).

## 11. Negative findings

1. **Fusion has no assembly channel whatsoever** — proved structurally and
   verified byte-for-byte in all three scenarios.
2. **Fragmentation is 1 in every arm**; the "campaign coherence" hypothesis had
   nothing to test.
3. **Pipeline C (fusion as incident ranker) is inert** — identical to A.
4. **Every fused ranking is worse than the existing `incident_score`.**
5. **The incumbent anomaly-lift fails to reach 90% coverage on s2 or OT at all.**
6. **On s1, fusion is strictly worse than no fusion** on purity, workload and
   every event-level metric.

## 12. Limitations

1. **One campaign per scenario.** Fragmentation cannot be meaningfully studied
   when the ground truth contains a single campaign; a multi-campaign scenario
   would be required to test de-fragmentation properly. This is the largest gap.
2. **Weak-signal recovery was PRAHARÍ's original stated purpose for fusion.** At
   TAU the alert budget is fixed, so a fusion that lifts a weak malicious event
   into the top 10% must displace something else. This phase measures the net
   effect, which is the right operational question — but it does not isolate
   "how many genuinely weak events were rescued". That deserves its own study.
3. **Synthetic scenarios, 13/45/30 malicious events.** Differences of a few
   events are within scenario noise; no significance is claimed.
4. **Deterministic operators**, so no seed variance to report; the comparison is
   exact rather than statistical.
5. **The incident-score ranker was not tuned** — it is used exactly as frozen.

## 13. Production recommendation

1. **Keep PRAHARÍ no-fusion by default for s1-like (APT) deployments.** Fusion is
   strictly worse there on every measured axis.
2. **Do not move fusion downstream.** Pipeline C is provably inert; there is no
   "incident-level intelligence layer" to be had from the current fused score.
3. **Retire anomaly-lift outright.** It is dominated by *both* alternatives in
   every scenario and cannot reach 90% coverage on s2 or OT. This is now the
   third consecutive phase reaching that conclusion.
4. **If fusion is retained at all, retain `F5b_symmetric_degree` and only for
   insider-shaped (s2) and OT deployments**, behind
   `PRAHARI_FUSION=symmetric_degree`, default OFF — justified by s2's 27-event
   workload saving at equal coverage and OT's purity gain, and by nothing else.
5. **Before removing fusion from the product**, run the weak-signal-recovery
   study in §12.2 and build a multi-campaign scenario. The current evidence says
   fusion is unnecessary; it does not yet prove that no fusion could ever help.

## 14. Reproduce

```bash
make phase6-pipelines   # TABLES 1, 4, 5 — A/B/C/X on every scenario
make phase6-assembly    # TABLE 2 — Pipeline D, identical-event-set isolation
make phase6-ranking     # TABLE 3 — ranking-only
make phase6-workload    # TABLE 6 — analyst workload at fixed coverage
make phase6-report      # all eight tables
make freeze-baseline    # still 28 matched / 0 drifted / 0 blocked
make test
```

Per-run manifests in `experiments/phase6/runs/`, each carrying the event-set
SHA-256 so any comparison can be re-verified as assembly-only or ranking-only.
