# SENTINEL Phase 10 — Assembly-v2 Operational Validation

**Branch** `sentinel-phase10-assembly-v2-validation` (from `sentinel-phase9-stage1-similarity` @ `24d693d`)
**Status** complete · **57 new tests** · `make freeze-baseline` = **28 matched, 0 drifted, 0 blocked**
**New AI** none. Detector, scores, selection, TAU, PR_ALPHA all frozen.
**`services/` unmodified** — the candidate is validated, not deployed.

Plan and pre-declared measures: [`PHASE10_PLAN.md`](PHASE10_PLAN.md).

---

## 1. The three arms

| arm | OP1 | OP3 | OP4 |
|---|---|---|---|
| **A — CURRENT** | current | current | unbounded transitive closure |
| **B — TEMPORAL** | current | current | C1 MAX_SPAN |
| **C — ASSEMBLY-V2** | E-ACTOR-INFRA | E-ACTOR-INFRA | C1 MAX_SPAN |

## 2. Detection equality (TABLE 2) — asserted, not assumed

Every arm receives a byte-identical selected event set, anomaly scores, timestamps and
entity records. The four hashes are recomputed **after** each arm runs and compared;
a mismatch aborts the experiment. **All identical in all eight scenarios.** Total
events inside incidents is also identical per scenario — assembly regroups events, it
never adds or drops them.

---

## 3. The headline tradeoff (TABLES 1, 4, 10)

| scenario | arm | incidents | contaminated events | removed per added incident |
|---|---|---|---|---|
| s1 | A / B | 4 | 38 | – |
| s1 | **C** | 8 | **10** | 7.0 |
| s2 | A / B | 8 | 180 | – |
| s2 | **C** | 15 | **141** | 5.6 |
| ot | A / B | 4 | 15 | – |
| ot | **C** | 5 | **4** | 11.0 |
| MC1 | A | 8 | 164 | – |
| MC1 | **C** | 16 | **131** | 4.1 |
| MC3 | A / B | 8 | 159 | – |
| MC3 | **C** | 16 | **105** | 6.8 |
| MC4 | A | 9 | 84 | – |
| MC4 | **C** | 17 | **14** | 8.8 |
| MC8 | A | 9 | 77 | – |
| MC8 | **C** | 19 | **12** | 6.5 |

**C buys between 4.1 and 11.0 contaminated events removed per additional incident.**
Contaminated *incident count* barely moves (1–2 in every arm) because with one or two
campaigns there is only ever a handful of campaign-bearing incidents; the reduction is
in contaminated **events**, which is where the analyst cost actually sits.

---

## 4. Why the incident count rises (TABLES 3, 6, 7)

**It is not campaign fragmentation.** Per-campaign fragment counts and recall are
identical under all three arms in every scenario (recall 1.000; OT 0.733 throughout).

It is **benign clusters splitting**: W8 — incidents containing *zero* malicious events —
rises in lock-step with the incident count (MC1 7 → 14, MC8 7 → 14, s1 3 → 6). Every
added incident is a benign cluster that the current assembler had glued to another
benign cluster through a shared multi-user server.

Incident size collapses accordingly:

| scenario | arm | median size | p95 | max |
|---|---|---|---|---|
| MC1 | A | 66.0 | 202 | 254 |
| MC1 | **C** | **32.5** | – | **176** |
| MC3 | A | 73.0 | 190 | 212 |
| MC3 | **C** | **28.5** | – | **134** |
| MC8 | A | 52.0 | 170 | 171 |
| MC8 | **C** | **25.0** | – | **128** |
| s2 | A | 70.0 | 184 | 225 |
| s2 | **C** | **32.0** | 130.7 | **186** |

**The largest thing an analyst must open shrinks by 25–37% and the median halves.**

---

## 5. The coverage frontier — the result the incident count hides (TABLE 9)

Incidents are opened in PRAHARÍ's own ranking order, so this is the cost of working the
real queue top-down. MC8, three campaigns:

| target | arm | incidents | **events reviewed** | contamination | **precision** |
|---|---|---|---|---|---|
| 50% | A | 1 | 170 | 77 | 0.547 |
| 50% | **C** | 2 | **65** | **12** | **0.815** |
| 70% | A | 1 | 170 | 77 | 0.547 |
| 70% | **C** | 3 | **105** | **12** | **0.886** |
| 90% | A | 1 | 170 | 77 | 0.547 |
| 90% | B | 3 | 170 | 77 | 0.547 |
| 90% | **C** | 3 | **105** | **12** | **0.886** |
| 95% | A | 2 | **180** | 77 | 0.572 |
| 95% | **C** | 14 | 605 | 12 | 0.162 |

**At every target up to 90%, C reaches the same coverage reviewing 38% fewer events at
62% better precision.** The tail reverses sharply: at 95% coverage C needs 605 events
across 14 incidents against A's 180 across 2. The deep tail is expensive for C because
the last few malicious events sit in small, low-ranked incidents that C has separated
out rather than swept up inside a large one.

---

## 6. Purity (TABLE 5) — a prediction that was wrong

Prediction 4 said C would improve the top of the purity distribution while mean purity
might fall. **The top end barely improves and the picture is mixed**: pure-incident
fraction goes 0.00 → 0.06 (MC1), 0.12 → 0.06 (MC3, *worse*), 0.11 → 0.21 (MC8),
0.11 → 0.12 (MC4). Median purity is **0.000 under every arm in every scenario**, and
`frac_ge_90` is 0.00 almost everywhere.

That is worth stating plainly: **no arm produces incidents an analyst would call clean.**
Even the candidate leaves most incidents dominated by benign events. C reduces *how
much* benign material is attached, not the fundamental shape of the output.

---

## 7. Campaign separation (TABLE 7, 12)

| scenario | A merged | B merged | C merged |
|---|---|---|---|
| MC1 | 1 | **0** | **0** |
| MC2 | 1 | 1 | 1 |
| MC3 | 1 | 1 | **0** |
| MC4 | 1 | **0** | **0** |
| MC8 | 2 | **0** | **0** |

**B (C1 alone) fixes the temporal merges — MC1, MC4, MC8 — but cannot touch MC3**, whose
campaigns merge at stage 1 through the shared server. **Only C fixes MC3.** MC2 stays
merged under every arm and correctly so: its two campaigns are entity-identical
(same user, same host, concurrent), which is a composition artifact, not a defect.

**UNAVAILABLE, unchanged and not fabricated:** MC5 (no pair of campaigns shares a user
— attack identities are module constants) and MC7 (s1 has one external IP, both s2
campaigns have none).

---

## 8. Single-campaign regression (TABLE 11)

**A and B are byte-identical on s1, s2 and OT** — C1 changes nothing there because no
incident ever exceeded 30 days.

**C does change them**, and this is expected rather than a regression: E-ACTOR-INFRA
removes cross-actor host-only edges in the *benign background* too. Campaign recall is
unchanged (1.000 / 1.000 / 0.733), contamination falls 74% (s1 38→10), 22% (s2 180→141)
and 73% (OT 15→4), and median incident size roughly halves. No detection changed.

---

## 9. Unknown / missing actor semantics (TABLE 14) — a defect this phase caught

Phase 10 formalised four actor states: `KNOWN`, `MISSING` (absent / `None` / `NaN`),
`UNKNOWN` (a declared placeholder such as `"unknown"`, `"-"`, `"n/a"`, `"null"`), and
`CONFLICTING` (≥2 distinct known actors in a component). The required invariant is
**fail-open**: suppression needs positive evidence of two different *known* actors.

**The Phase 9 rule violated this.** `_actor()` filtered `None`/`NaN`/empty but not
placeholder tokens, so an actor literally named `"unknown"` was read as a real, distinct
person and *did* suppress an edge. The ablation caught it, and the rule was corrected so
that every placeholder collapses to "no known actor". The invariant now holds for all
seven ablation cases.

**Measured limitation:** all eight scenarios contain **zero** missing or unknown actors
among selected events. The unknown-actor branch is exercised **only by synthetic
fixtures**, so no claim about real-world robustness to missing actor data is made here.

---

## 10. Pareto analysis (TABLE 15) — no arm dominates

Across the declared five axes (campaigns recovered, contaminated events, W1, W2, mean
purity):

> **No arm dominates any other, in any scenario, in either direction.
> All three arms are Pareto-optimal.**

The reason is structural: C always improves contaminated events and always worsens W2
(incidents per campaign recovered). There is no ordering of these two that the data can
settle — **it is a policy choice, not an empirical one.**

### Cost sensitivity (§T) — reported as declared, including its limitation

Under all four pre-declared regimes, **`A_current` is cheapest in every scenario,
unanimously.** That result must be read with its cause: the declared formula charges
`c_contam × contaminated_INCIDENTS`, and contaminated-incident *count* is nearly
invariant across arms (1–2 everywhere) because there are only one to three campaigns.
The model therefore reduces in practice to "fewer incidents and fewer events are
cheaper", which mechanically favours A and is close to blind to C's actual gain — a
73–84% reduction in contaminated **events**.

The regime was declared before evaluation and **has not been retuned to change the
answer**. The honest conclusion is that this cost model is uninformative for this
comparison, and the raw metrics — which the plan designated primary — carry the result.

---

## 11. Required conclusions

1. **Does C1 improve assembly integrity?** Yes — it eliminates the transitive temporal
   violations and fixes campaign merging on MC1, MC4 and MC8.
2. **Does E-ACTOR-INFRA add value beyond C1?** Yes — MC3 is fixed only by C, and
   contamination falls far further (MC4 84→14 vs 84 under B; MC8 77→12 vs 77).
3. **Does C reduce cross-campaign contamination?** Yes, by 22–84% across all eight
   scenarios.
4. **Does C preserve campaign recall?** Yes — identical in every scenario.
5. **Does C introduce fragmentation?** No — per-campaign fragment counts are unchanged.
6. **Why does incident count increase?** Benign clusters that were glued together
   through shared multi-user servers are separated. W8 rises exactly in step.
7. **Legitimate separation or harmful fragmentation?** Legitimate: no campaign is split,
   median incident size halves, and the largest incident shrinks 25–37%.
8. **How much does the workload proxy change?** W1 (events per campaign) is
   **identical** — the same events are reviewed either way. W2 (incidents per campaign)
   roughly doubles. W3 is identical across arms. W5/W6/W7 all improve.
9. **Contaminated incidents prevented per added incident?** Contaminated incident
   *count* is nearly invariant; in *events* the answer is 4.1–11.0 removed per added
   incident.
10. **Does C dominate A?** **No.**
11. **Does C dominate B?** **No.**
12. **Is C Pareto-optimal?** **Yes — and so are A and B.** Nothing is dominated.
13. **Robust across s1/s2/OT?** Yes — recall unchanged, contamination improved.
14. **Robust across multi-campaign?** Yes on MC1/MC3/MC4/MC8. MC2 is unfixable by any
    label-free rule and is correctly left merged.
15. **Effect of unknown/missing actor data?** Untested on real data (zero such events).
    The rule is now provably fail-open on synthetic fixtures.
16. **Is C production-ready?** **Not yet** — see §12.
17. **What validation remains?** §12.
18. **Should this become baseline-v2?** **Not automatically.** It is a strong candidate,
    but the arms are Pareto-incomparable, so adoption is a SOC policy decision that this
    evidence informs rather than settles.
19. **What must remain OFF by default?** Fusion (Phases 5–7), the GNN (Phases 3–4),
    anomaly-lift, and temporal neural models — all previously rejected and untouched.
20. **Simplest defensible production architecture?**
    `UEBA → event selection (TAU) → C1-bounded assembly → incident scoring → evidence`,
    with `E-ACTOR-INFRA` as a **configurable** policy rather than a hard default.

---

## 12. Outcome and recommendation

**OUTCOME B / E.** C reduces contamination materially and fixes a real merging defect,
but it increases the incident count and is worse in the deep-recall tail; different
scenarios and different SOC economics favour different arms.

**Recommendation — `C1 MAX_SPAN` as the default, `E-ACTOR-INFRA` as configurable policy.**

- **Adopt C1 unconditionally.** It is byte-identical to current on s1/s2/OT, fixes real
  temporal violations, adds essentially no workload, and nothing in ten phases argues
  against it. This is the cheap, safe half of the candidate.
- **Ship E-ACTOR-INFRA as an opt-in policy, defaulting OFF**, because the evidence
  cannot decide it: it is strictly better on contamination and incident size, strictly
  worse on incident count and 95%-coverage cost, and Pareto-incomparable overall. A SOC
  that triages by incident should leave it off; a SOC that triages by event, or that
  cares about the size of the largest incident, should turn it on.

Stating this as "C wins" would misrepresent the measurement.

---

## 13. Remaining validation before adoption

- **No human study.** Every workload figure is a structural **proxy**; no analyst was
  timed. Whether 19 small incidents beat 9 large ones is unresolved by this data.
- **The declared cost model is uninformative** here (§10) and needs a contaminated-
  *event* term to be decision-useful. Redefining it now would be fitting the metric to
  the answer, so it is left as declared and flagged instead.
- **Unknown/missing actors are untested on real data** — zero such events exist in any
  scenario.
- **Purity remains poor under every arm** (median 0.000). The candidate reduces
  contamination without making incidents clean; that gap is the next real problem.
- **Synthetic campaigns only**, and one shared-infrastructure entity (`DB-EXAMS`).
- **MC5 / MC7 remain UNAVAILABLE**; `extip` is untested as a merge entity.
- **OP2 remains unbounded** (Phase 8's latent D3), untouched by this phase.
- **Neo4j persistence and the console** were not exercised.

---

## 14. Artifacts, code, reproduction

| path | contents |
|---|---|
| `experiments/phase10/phase10_selection_manifest.json` | proxies, regimes, dominance axes — declared pre-evaluation |
| `experiments/phase10/arms.json` · `runs/*.json` | TABLES 1–12, 15 |
| `experiments/phase10/actor_ablation.json` | TABLE 14 |
| `experiments/phase10/order_invariance.json` | determinism |
| `packages/research/assembly/v2_validation/{metrics,cost}.py` | declared metrics + cost sensitivity |
| `scripts/phase10_{experiment,report}.py` | runners and TABLES 1–16 |
| `tests/test_phase10_assembly_v2.py` | 57 gates |

```bash
make phase10-declare   # MUST run first
make phase10-run phase10-ablate phase10-order
make phase10-report
make freeze-baseline   # 28 matched, 0 drifted, 0 blocked
```

## 15. Verification status

| check | result |
|---|---|
| Phase 10 gates | **57 passed** |
| detection equality across arms | **identical in all 8 scenarios** |
| `freeze-baseline` | **28 matched, 0 drifted, 0 blocked** |
| `baseline_v1.yaml` | untouched |
| `services/` | **unmodified** |
| label leakage | none (AST-asserted) |
| fail-open actor invariant | holds (was violated; fixed this phase) |
| new AI / fusion / new dependency | none |
