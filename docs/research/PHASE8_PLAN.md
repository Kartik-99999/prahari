# SENTINEL Phase 8 — Assembly Integrity: EXPERIMENTAL PLAN

**Branch** `sentinel-phase8-assembly-integrity` (from `sentinel-phase7-weak-signal-multicampaign` @ `9b901a0`)
**Written BEFORE implementation.** Every contract below is declared here and frozen
before any corrected assembler is evaluated.

**No new AI.** No model, no learned parameter, no new dependency. Deterministic,
zero-parameter, CPU-only.

---

## 1. Assembly map — there are FOUR connectivity operations, not two

Traced through `services/graph/fuse.py` and `services/graph/incidents.py`.

| # | operation | rule | temporally bounded? |
|---|---|---|---|
| **OP0** | event eligibility | `fused_score >= TAU` (0.90) | n/a |
| **OP1** | pairwise similarity edge (`build_similarity_graph`) | shared entity of an active kind **and** `|Δt| <= WINDOW` (48 h), weight `IDF × exp(−Δt/24h)`; entities appearing in > `MAX_ENTITY_EVENTS` (1500) events are skipped | **YES — 48 h** |
| **OP2** | `connected_components(sim_graph ∩ selected)` | transitive closure over OP1 edges | **NO — unbounded** |
| **OP3** | pairwise meta merge | components share a `KEY_KINDS` entity (`host`, `extip`) **and** `_interval_gap <= CAMPAIGN_WINDOW` (30 d) | **YES — 30 d** |
| **OP4** | `connected_components(meta)` | transitive closure over OP3 edges | **NO — unbounded** |
| **OP5** | `MIN_EVENTS` filter | drop components with < 2 events | n/a |
| **OP6** | scoring + ranking | `anom_mass + 3·hosts + 4·extips + 12·lateral + 0.2·span_days` | n/a |

**The temporal guards sit only on the pairwise operations (OP1, OP3). Both transitive
closures (OP2, OP4) are unbounded.** Phase 7 described two merge stages; there are
four connectivity operations, and the two that are unbounded are the ones no check
protects.

### Entity/graph semantics (§O), for the record

- **Similarity kinds** (`GRAPH_KINDS`): `host`, `process`, `file`, `extip`; `user` is
  added automatically in INSIDER mode (external-anchor fraction < 0.15).
- **Merge kinds** (`KEY_KINDS`): `host`, `extip` only — *narrower* than the similarity
  kinds. A `user`-only relationship can create an OP1 edge but never an OP3 merge.
- **Entity equality** is exact string match on `(kind, value)`; `process` and `file`
  are host-scoped composite keys.
- **Transitivity** is introduced solely by the two `connected_components` calls.
- No new relation type is added in Phase 8.

---

## 2. Defects, as measured (not hypothesised)

### D1 — TRANSITIVE STAGE-2 MERGE (confirmed, primary)

On `MC1_separated_same_generator`, with the current assembler:

- every pairwise OP3 merge is **legal**: max gap among merged pairs = **28 days** ≤ 30
- the resulting incident nevertheless spans **69 days**, over 12 components
- earliest and latest components are **66 days apart** and were **never directly
  merged** — they are joined by a diameter-3 chain

Measured maximum final incident span:

| scenario | max incident span | > CAMPAIGN_WINDOW? |
|---|---|---|
| s1 | 20.26 d | no |
| s2 | 27.03 d | no |
| ot | 20.94 d | no |
| **MC1** | **69.67 d** | **YES (2.3×)** |
| **MC4** | **73.63 d** | **YES (2.5×)** |

### D2 — BENIGN BRIDGE (confirmed in Phase 7)

A single benign-only component of **one event** merged two campaigns 36 days apart in
MC4. Merging is permitted by an intermediary that belongs to neither campaign.

### D3 — UNBOUNDED STAGE-1 (latent, NOT triggered in current data)

OP2 is a transitive closure over 48 h edges, so a chain of events each 47 h apart can
form one component of unbounded duration with no temporal check at all. **Measured, it
does not currently fire**: max stage-1 component span is 9.05 d (s1/s2/MC), 20.91 d
(ot) — all inside 30 d. D3 is an architectural hole, not an active fault, and will be
reported as such rather than inflated.

---

## 3. CAMPAIGN_WINDOW semantics (§N) — the choice that decides whether D1 is a bug

The current code implements **"maximum pairwise gap between two merged component
intervals"**. Two readings of the constant's intent conflict:

- The module docstring says the merge exists *"so a low-and-slow chain whose stages are
  >48h apart is reassembled into a single incident"* — i.e. CAMPAIGN_WINDOW is a
  **permission to merge across a quiet period**, which implies a *link-gap* semantics
  under which a 69-day incident with no gap over 28 days is **correct**.
- The constant's name and inline comment (*"merge components within this temporal
  span"*) imply a **bound on incident duration**, under which the same incident is a
  **violation**.

**This mismatch is the finding, and it is documented rather than silently resolved.**
Choosing either reading first would decide the result in advance, so **both are
declared now as candidate contracts and both will be evaluated**:

| id | contract | rule on a candidate merged component |
|---|---|---|
| **C1** | `MAX_SPAN` | `max(ts) − min(ts) <= CAMPAIGN_WINDOW` |
| **C2** | `LINK_GAP` | no gap between temporally consecutive member components exceeds `CAMPAIGN_WINDOW` (total duration unbounded) |

Under C2 the current behaviour is *already correct*, which is **OUTCOME C** for D1 and
must be reported if the evidence says so. Under C1 it is a violation. Neither is
assumed.

Both contracts are evaluated at **component level** (§E): a merge is accepted only if
the *resulting* component satisfies the contract — never merely the two boundary
components. This is what closes D1 and D2 together, since a benign bridge that
produces a contract-violating union is refused on the union, not on the bridge.

Both use the existing `CAMPAIGN_WINDOW = 30 days`. **No threshold is tuned in Phase 8.**

---

## 4. Assembler variants (§I)

| arm | description |
|---|---|
| **A — CURRENT** | `services.graph.incidents.assemble`, byte-for-byte unchanged |
| **B1 — INVARIANT-SAFE / C1** | OP4 replaced by component-level agglomeration under `MAX_SPAN` |
| **B2 — INVARIANT-SAFE / C2** | OP4 replaced by component-level agglomeration under `LINK_GAP` |

OP0–OP3, OP5, OP6 are **identical** across arms. Only OP4 changes. The detector, event
scores, TAU, PR_ALPHA, the similarity graph and the scoring formula are untouched, so
`events_A == events_B` holds by construction and is asserted every run (§J).

### Determinism and order-invariance

Replacing a connected-component closure with agglomeration risks order dependence. The
corrected algorithm therefore:

1. enumerates all OP3-legal candidate pairs;
2. sorts them by `(interval_gap, canonical_component_key)` where the key is derived
   from **member event ids**, never from input order;
3. accepts a merge only if the resulting union satisfies the declared contract;
4. repeats to a fixed point.

Content-derived ordering makes the output invariant under input permutation, which
§R tests with ≥5 permutations per scenario.

The candidate lives in `packages/research/assembly/invariants.py` — **research only**.
Production `services/graph/incidents.py` is not modified in this phase.

---

## 5. Experiment matrix

**Temporal boundary (§G)** — synthetic fixtures with declared timestamps: inside
window · exactly at boundary · just inside · just outside · sparse long campaign · two
separated campaigns · overlapping · transitive chain · bridge · multiple bridges.

**Bridge-event battery (§F)** — 8 variants: bridge highly/weakly anomalous · shares
host/user/network/multiple entities · between campaigns · outside window. The detector
is unchanged throughout; only assembly is under test.

**Transitive canonical case (§M)** — A@day0, B@day10, C@day20 with A–B and B–C valid,
A–C invalid. Mandatory regression.

**Multi-campaign (§H)** — MC1–MC4 exist from Phase 7. MC5 (shared user, distinct host)
was already reported **UNAVAILABLE** in Phase 7 (attack identities are module
constants) and remains so. MC6 (benign bridge) is constructible as a *synthetic
assembly fixture*, not a fabricated scenario. MC7 (shared network infrastructure) and
MC8 (three campaigns) will be attempted from the existing generators; anything not
constructible is reported UNAVAILABLE, never fabricated.

**Regression (§V)** — s1, s2, OT on the exact historical event sets. Expectation, from
the span measurements above: **all three are already within 30 days, so the correction
should be a no-op there.** That is a prediction recorded before the run.

**Freeze-baseline (§T)** — must remain 28/0/0. Since production assembly is not
modified, any drift would itself be a finding.

---

## 6. Label-leakage discipline (§P)

`campaign_id` exists only in ground truth and is used only for evaluation. Tests
assert it never reaches merge decisions, component construction, similarity, temporal
constraints, thresholds or scoring — including an AST check that the invariants module
never references a label symbol, and a runtime check that assembly output is identical
when every ground-truth label is withheld.

---

## 7. Deliverables

`packages/research/assembly/invariants.py` · `scripts/phase8_experiment.py` ·
`scripts/phase8_report.py` (TABLES 1–10) · `tests/test_phase8_assembly_integrity.py`
(≥30 meaningful tests) · `docs/research/PHASE8_ASSEMBLY_INTEGRITY.md` · immutable run
manifests under `experiments/phase8/`.

---

## 8. Predictions recorded before running

1. C1 will eliminate the 69.7 d and 73.6 d violations by construction.
2. C2 will leave them intact, because no consecutive gap exceeds 30 days — making the
   *semantics choice*, not the algorithm, the deciding factor.
3. s1/s2/OT will be unchanged under both contracts (all spans already < 30 d).
4. C1 will increase incident count on MC1/MC4 — the fragmentation cost is the thing to
   measure, and it may be the reason to reject C1.
5. The benign-bridge case will be closed by component-level validation under C1 but
   **not** under C2.

If a prediction is wrong, the prediction is reported as wrong.
