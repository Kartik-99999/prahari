# SENTINEL Phase 8 — Incident Assembly Integrity

**Branch** `sentinel-phase8-assembly-integrity` (from `sentinel-phase7-weak-signal-multicampaign` @ `9b901a0`)
**Status** complete · **268 tests pass** (60 new) · `make freeze-baseline` = **28 matched, 0 drifted, 0 blocked**
**New AI** none. Deterministic, zero-parameter, no new dependency.
**Production `services/graph/incidents.py` is NOT modified.** The corrected assembler is a research candidate.

Plan and pre-declared contracts: [`PHASE8_PLAN.md`](PHASE8_PLAN.md).

---

## 1. The assembler, mapped

There are **four** connectivity operations, not two. The temporal guards sit only on
the pairwise ones.

```
events with fused_score >= TAU (0.90)
        |
       OP1  pairwise similarity edge
            shared entity (host/process/file/extip [+user in insider mode])
            AND |dt| <= 48h,  weight = IDF x exp(-dt/24h)          [BOUNDED 48h]
        |
       OP2  connected_components(similarity graph)                 [UNBOUNDED]
        |
       OP3  pairwise meta merge
            components share a KEY_KIND entity (host, extip)
            AND interval_gap <= CAMPAIGN_WINDOW (30 d)             [BOUNDED 30d]
        |
       OP4  connected_components(meta graph)                       [UNBOUNDED]
        |
       OP5  drop components with < MIN_EVENTS (2)
        |
       OP6  score = anom_mass + 3*hosts + 4*extips + 12*lateral + 0.2*span_days
            rank desc, assign INC-nnn
```

Note that **`KEY_KINDS` (host, extip) is narrower than the similarity kinds** — a
`user`-only relationship can create an OP1 edge but can never drive an OP3 merge. A
test asserts this.

---

## 2. The defects

### D1 — unbounded transitive stage-2 merge (PRIMARY, confirmed)

On `MC1`, every pairwise OP3 merge is **legal** — the largest gap among merged pairs
is **28 days**, inside the 30-day window. The resulting incident nevertheless spans
**69.7 days** across 12 components whose endpoints are **66 days apart** and were
**never directly merged**: they are joined by a diameter-3 chain.

This is the defining shape of a transitive-closure defect — every local step is valid
and the global property still fails.

| scenario | max incident span | violates 30 d? |
|---|---|---|
| s1 | 20.26 d | no |
| s2 | 27.03 d | no |
| ot | 20.94 d | no |
| MC1 | **69.67 d** | **yes (2.3×)** |
| MC4 | **73.63 d** | **yes (2.5×)** |
| **MC8 (3 campaigns)** | **88.63 d** | **yes (3.0×)** |

### D2 — benign bridge (confirmed, Phase 7 + unit fixture)

A component containing no campaign events can be a link in the OP4 chain. In MC4 a
**single benign event** merged two campaigns 36 days apart. Reproduced deterministically
in `test_bridge_merges_incompatible_campaigns_under_current_assembler`.

### D3 — unbounded stage-1 (LATENT, does **not** currently fire)

OP2 is also a transitive closure with no temporal check, so a chain of events 47 h
apart could form a component of unbounded duration. **Measured, it does not happen**:
max stage-1 component span is 9.05 d (s1/s2/MC) and 20.91 d (ot), all inside 30 d.
Reported as an architectural hole, not an active fault.

---

## 3. CAMPAIGN_WINDOW semantics — the choice that decides whether D1 is a bug

The implementation realises **"maximum pairwise gap between two merged component
intervals"**. The codebase states two incompatible intents:

- the docstring — *"a low-and-slow chain whose stages are >48h apart is reassembled
  into a single incident"* — reads as a **permission to merge across a quiet period**,
  a bound on the gap between consecutive stages;
- the constant's name and comment — *"merge components within this temporal span"* —
  read as a **bound on incident duration**.

**This mismatch is the finding.** Both readings were declared as candidate contracts
*before* any corrected assembler ran:

| id | contract | rule on the RESULTING merged component |
|---|---|---|
| **C1** | `MAX_SPAN` | `max(ts) − min(ts) <= 30 d` |
| **C2** | `LINK_GAP` | no gap between consecutive member intervals > 30 d |

Measured maximum **link gap** is 26.90 d (MC1), 29.55 d (MC4) — both *under* 30. So:

> **Under C2 the current behaviour is already correct; under C1 it is a violation.
> The semantics choice, not the algorithm, decides whether PRAHARÍ has a bug here.**

Both are evaluated below. Neither was assumed.

---

## 4. The correction

`packages/research/assembly/invariants.py` replaces **OP4 only** with deterministic
greedy agglomeration that accepts a merge **only if the resulting union satisfies the
declared contract** — validating the *result*, never the two boundary components.
This is what closes D1 and D2 together: a benign bridge whose union breaches the
contract is refused on the union.

Candidate pairs are sorted by `(interval_gap, canonical_component_key)`, both derived
from content (sorted member event ids, timestamps) and never from input order.

OP0–OP3, OP5 and OP6 are untouched, and the **production `_build_incident` is passed
by reference** rather than reimplemented, so incident scoring cannot drift between
arms.

---

## 5. Results

### TABLE 1 / 3 / 7 — merging and violations

| scenario | arm | incidents | coverage | max span | violations | merged | separation |
|---|---|---|---|---|---|---|---|
| MC1 | current | 8 | 1.000 | 69.67 | 1 | 1 | 0.00 |
| MC1 | **C1** | 9 | 1.000 | **27.03** | **0** | **0** | **1.00** |
| MC1 | C2 | 8 | 1.000 | 69.67 | 1 | 1 | 0.00 |
| MC2 | current | 8 | 1.000 | 27.03 | 0 | 1 | 0.00 |
| MC2 | **C1** | 8 | 1.000 | 27.03 | 0 | **1** | **0.00** |
| MC3 | current | 8 | 1.000 | 28.63 | 0 | 1 | 0.00 |
| MC3 | **C1** | 8 | 1.000 | 28.63 | 0 | **1** | **0.00** |
| MC4 | current | 9 | 1.000 | 73.63 | 1 | 1 | 0.00 |
| MC4 | **C1** | 10 | 1.000 | **27.03** | **0** | **0** | **1.00** |
| MC4 | C2 | 8 | 1.000 | 73.63 | 1 | 1 | 0.00 |
| MC8 | current | 9 | 1.000 | 88.63 | 2 | 2 | 0.00 |
| MC8 | **C1** | 12 | 1.000 | **27.03** | **0** | **0** | **1.00** |
| MC8 | C2 | 8 | 1.000 | 88.63 | 2 | 2 | 0.00 |

**C1 eliminates every temporal violation and every invalid cross-campaign merge in
MC1, MC4 and MC8** — including full separation of three simultaneous campaigns.

**MC2 and MC3 are untouched by any contract.** Phase 7 already showed why: their
campaigns share a stage-1 similarity component, so the merge happens at OP2 where
CAMPAIGN_WINDOW is never consulted. **This is OUTCOME E for those two compositions —
their problem is stage-1 similarity, not the campaign window** — and no OP4 correction
can address it.

**C2 changes nothing for the better and something for the worse**: it leaves all
violations intact and on MC4/MC8 produces *fewer, larger* incidents than the current
assembler (contamination 84→100 on MC4, 77→92 on MC8), because permissive
agglomeration merges in a different order than the closure.

### TABLE 4 — fragmentation: the cost that did not materialise

| scenario | arm | per-campaign recall / fragments |
|---|---|---|
| MC1 | current | A 1.00/f1 · B 1.00/f1 |
| MC1 | **C1** | A 1.00/f1 · B 1.00/f1 |
| MC4 | current | A 1.00/f1 · B 1.00/f2 |
| MC4 | **C1** | A 1.00/f1 · B 1.00/f2 |
| MC8 | current | A 1.00/f1 · B 1.00/f2 · C 1.00/f2 |
| MC8 | **C1** | A 1.00/f1 · B 1.00/f2 · C 1.00/f2 |

**Fragmentation is identical in every composition. Campaign recall stays 1.000.** The
extra incidents C1 produces are the *separation of previously-merged campaigns*, not
the splitting of a campaign. This was the main risk in the plan (prediction 4 called
for a fragmentation cost) and it did not occur — the prediction was wrong.

### TABLE 5 — contamination and purity

Weighted purity is **identical** across arms (MC1 0.132, MC4 0.085, MC8 0.151), and
contamination is **unchanged** under C1 (164, 84, 77). Mean per-incident purity
**improves substantially**:

| scenario | current | C1 |
|---|---|---|
| MC1 | 0.044 | **0.135** |
| MC4 | 0.154 | **0.213** |
| MC8 | 0.172 | **0.345** |

### TABLE 10 — analyst workload

| scenario | arm | incidents | events reviewed | events/incident |
|---|---|---|---|---|
| MC1 | current | 8 | 681 | 85.1 |
| MC1 | **C1** | 9 | **681** | **75.7** |
| MC4 | current | 9 | 679 | 75.4 |
| MC4 | **C1** | 10 | **679** | **67.9** |
| MC8 | current | 9 | 681 | 75.7 |
| MC8 | **C1** | 12 | **681** | **56.8** |

**Total events reviewed is identical.** The analyst opens 1–3 more incidents, each
materially smaller and each corresponding to one campaign rather than several.

### TABLE 9 — s1 / s2 / OT regression

All three scenarios are **byte-identical under all three arms** — same incident count,
same coverage, same purity, same max span, same contamination, `identical = True`.
The correction is a **no-op on every historical single-campaign scenario**, exactly as
predicted, because none of them ever exceeded 30 days.

### TABLE 8 — order invariance

5 permutations × 8 scenarios × 3 arms: **1 distinct signature everywhere. All
INVARIANT.**

---

## 6. Compositions and UNAVAILABLE

**MC8 (three campaigns)** — CONSTRUCTED. `s1_a` + `s2_a`(+30 d) + `s2_b`(+60 d), zero
event-id collisions, all in the scenario2 network. 6820 events, 103 malicious.

**MC5 (shared user, distinct host)** — **UNAVAILABLE.** Attack identities are module
constants (s1: `admin.it`/`exam.clerk`; both s2 runs: `data.analyst`). Unchanged from
Phase 7.

**MC7 (shared network infrastructure)** — **UNAVAILABLE.** Measured over malicious
events: s1 has exactly one external address (`203.0.113.66`) and **both s2 campaigns
have none** — the insider scenario is purely internal. A shared-extip pair would
require rewriting `dst.ip` on real events. Not fabricated.

---

## 7. Required conclusions

1. **What is wrong with the current assembly semantics?** Its temporal guards are
   pairwise, but its merging is transitive. Two `connected_components` calls (OP2,
   OP4) impose no temporal constraint, so pairwise-legal steps compose into
   globally-invalid incidents.
2. **Is CAMPAIGN_WINDOW enforced at every merge operation?** **No.** It is consulted
   only at OP3. OP2 and OP4 ignore it entirely.
3. **Can a benign event bridge independent campaigns?** **Yes.** A single benign event
   merged two campaigns 36 days apart in MC4; reproduced as a unit fixture.
4. **Can transitive merges violate global temporal coherence?** **Yes** — measured
   69.7 d, 73.6 d and 88.6 d incidents built entirely from ≤28-day legal hops.
5. **Does the corrected invariant eliminate invalid merges?** **Under C1, yes** — every
   violation and every invalid cross-campaign merge in MC1/MC4/MC8 removed. Under C2,
   no, by design.
6. **Does it introduce fragmentation?** **No.** Per-campaign fragment counts and recall
   are identical to current in every composition.
7. **Does it affect legitimate single-campaign scenarios?** **No.** s1/s2/OT are
   identical under all arms.
8. **Does it change event detection?** **No.** Same detector, same selection; identical
   selection hash asserted per run.
9. **Does it change event scores?** **No.** Assembly never touches scores;
   `_build_incident` is the production function, passed by reference.
10. **Does it improve campaign separation?** **Yes, where OP4 is the cause**: 0.00 →
    1.00 on MC1, MC4 and MC8. **No** on MC2/MC3, where the campaigns merge at stage 1.
11. **Does it reduce contamination?** **No — it holds it constant** (164/84/77
    unchanged). The gain is in mean purity (up to 2×) and in incident granularity, not
    in fewer benign events.
12. **What is the production-safe assembly contract?** An incident is valid iff, for
    the **resulting** component: it is connected via OP1/OP3 relations; and
    `max(ts) − min(ts) <= CAMPAIGN_WINDOW` (C1). Merges are validated on the union,
    accepted nearest-first, in a content-derived order.
13. **Should the correction become a baseline-v2 candidate?** **Yes — as a candidate,
    not a retrofit.** It is a strict improvement where it acts and a no-op everywhere
    else, but adoption requires §8.
14. **What validation remains?** See §8.

---

## 8. Remaining validation before production adoption

- **Stage-1 (OP2) is untouched and is the real cause on MC2/MC3.** A separate
  correction to similarity-component construction is needed; Phase 8 deliberately did
  not attempt it, having found it is a *different* defect (OUTCOME F: two defects
  interact).
- **D3 is unfixed.** OP2 remains unbounded; it simply does not fire on current data.
- **The C1-vs-C2 semantics decision is a product decision, not an empirical one.** The
  evidence shows what each implies; choosing MAX_SPAN means accepting that a genuine
  campaign longer than 30 days will be split, which no current scenario exercises.
- **Only synthetic campaigns.** All multi-campaign evidence comes from PRAHARÍ's own
  generators.
- **MIN_EVENTS stranding.** A refused merge can leave a fragment below MIN_EVENTS
  which is then dropped. It did not occur in any real scenario (membership delta 0
  everywhere) but is demonstrated in a unit fixture and must be monitored.
- **Neo4j persistence and the console** were not exercised; the candidate has only
  been run through the research harness.

---

## 9. Outcome classification

| outcome | verdict |
|---|---|
| **A** — removes invalid merges with no meaningful downside | **YES for C1 on MC1/MC4/MC8** |
| B — reduces merging but unacceptable fragmentation | no — fragmentation unchanged |
| **C** — current assembly already correct under stronger tests | **YES under contract C2** |
| D — invariant incompatible with long campaigns | not observed, but *would* apply to a real >30-day campaign |
| **E** — the problem is stage-1 similarity, not CAMPAIGN_WINDOW | **YES for MC2/MC3** |
| **F** — multiple defects interact | **YES — D1 (OP4) and stage-1 mixing are independent** |

---

## 10. Artifacts and code

| path | contents |
|---|---|
| `experiments/phase8/assembly_map.json` | TABLE 2 — merge-operation audit |
| `experiments/phase8/compare.json` | TABLES 1, 3–7, 9, 10 |
| `experiments/phase8/order_invariance.json` | TABLE 8 |
| `experiments/phase8/mc8_composition.json` | MC8 provenance + UNAVAILABLE |
| `experiments/phase8/runs/*.json` | one immutable manifest per scenario × arm |
| `packages/research/assembly/invariants.py` | contracts, `agglomerate`, `assemble_safe` |
| `scripts/phase8_experiment.py` | `map` · `compose8` · `compare` · `order` |
| `scripts/phase8_report.py` | TABLES 1–11 |
| `tests/test_phase8_assembly_integrity.py` | 60 gates |

```bash
make phase8-map        # audit every merge operation
make phase8-compose8   # three-campaign stream
make phase8-compare    # current vs C1 vs C2
make phase8-order      # permutation invariance
make phase8-report     # TABLES 1-11
make freeze-baseline   # 28 matched, 0 drifted, 0 blocked
```

## 11. Verification status

| check | result |
|---|---|
| full test suite | **268 passed** |
| Phase 8 gates | **60 passed** |
| `freeze-baseline` | **28 matched, 0 drifted, 0 blocked** |
| `baseline_v1.yaml` | untouched |
| `services/graph/incidents.py` | **unmodified** (verified by `git diff`) |
| event-set equality | asserted per run; selection hash recorded |
| order invariance | 5 permutations × 8 scenarios × 3 arms, all invariant |
| new AI / new dependency | none |
