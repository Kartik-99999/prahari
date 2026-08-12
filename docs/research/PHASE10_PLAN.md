# SENTINEL Phase 10 — Assembly-v2 Operational Validation: EXPERIMENTAL PLAN

**Branch** `sentinel-phase10-assembly-v2-validation` (from `sentinel-phase9-stage1-similarity` @ `24d693d`)
**Written BEFORE implementation.** Every workload proxy, cost regime and dominance
rule below is declared here and frozen before any arm is evaluated.

**No new AI.** No detector change, no fusion, no ML. Only incident assembly differs
between arms. `services/graph/{fuse,incidents}.py` remain unmodified.

---

## 1. The question

Phase 9 established that `C1 + E-ACTOR-INFRA` reduces contamination sharply while
leaving campaign recall and fragmentation unchanged. It also roughly **doubles incident
count**. Phase 10 does not ask whether contamination falls — it does. It asks:

> **Is the contamination reduction worth the extra incidents an analyst must triage?**

The desired outcome is not "the new algorithm wins". It is that we can defend exactly
which assembly policy a SOC should run, and why.

---

## 2. Three arms

| arm | stage-1 (OP1) | stage-2 pair (OP3) | stage-2 grouping (OP4) |
|---|---|---|---|
| **A — CURRENT** | current | current | unbounded transitive closure |
| **B — TEMPORAL** | current | current | **C1 MAX_SPAN** |
| **C — ASSEMBLY-V2** | **E-ACTOR-INFRA** | **E-ACTOR-INFRA** | **C1 MAX_SPAN** |

Arm C is Phase 9's arm D. All three consume an **identical** selected event set, event
scores, timestamps, entities and detector output; §C equality is asserted per scenario
per run, and a violation fails the experiment.

---

## 3. Frozen semantics (§P)

**C1 MAX_SPAN**, carried forward verbatim from Phase 8:

```
satisfies(component) := (max(member timestamps) − min(member timestamps)) <= CAMPAIGN_WINDOW
CAMPAIGN_WINDOW = 30 days ; comparison is <= , so the boundary is INCLUSIVE
```

validated on the union of a candidate merge, never on the two boundary components.
Below/at/above boundary are tested explicitly.

**E-ACTOR-INFRA**, carried forward verbatim from Phase 9, applied at OP1 and OP3.

---

## 4. Actor-state taxonomy — frozen here (§N)

Phase 9 found that pandas' `NaN` is truthy, so a *missing* actor was being read as a
*known, distinct* actor. Phase 10 formalises four states:

| state | definition |
|---|---|
| `KNOWN` | `actor.user` present, non-empty after strip |
| `MISSING` | field absent, `None`, or `NaN` |
| `UNKNOWN` | present but a declared placeholder (`""`, `"-"`, `"unknown"`, `"n/a"`, `"null"`, case-insensitive) |
| `CONFLICTING` | a component carries ≥2 distinct KNOWN actors |

**Required invariant:** `MISSING` and `UNKNOWN` must **never** satisfy "distinct
actor". Suppression requires *positive evidence of two different known actors*;
insufficient actor evidence must leave connectivity untouched (fail-open).

**Measured limitation, recorded up front:** all eight scenarios have **zero
MISSING/UNKNOWN actors** among selected events (213/677/134/681/678/681/679/681 known,
0 missing). The unknown-actor branch is therefore exercised **only by synthetic
fixtures**, and no claim about real-world robustness to missing actors can be made.

---

## 5. Workload proxies — declared before evaluation (§E, §S)

These are **proxies**, not measured analyst time. No user study exists, so the report
will say "analyst workload proxy" throughout.

| id | definition |
|---|---|
| **W1** | events in incidents ÷ campaigns recovered |
| **W2** | incidents reviewed ÷ campaigns recovered |
| **W3** | benign events in incidents ÷ malicious events recovered |
| **W4** | contaminated (benign) events in campaign-bearing incidents ÷ campaigns recovered |
| **W5** | largest incident size (events) |
| **W6** | median incident size |
| **W7** | p95 incident size |
| **W8** | count of incidents containing **zero** malicious events |

A campaign counts as *recovered* if ≥1 of its events appears in any incident.
**Raw metrics are primary.** Lower is better for W1–W8.

### Purity distribution (§H)

min, p10, p25, median, mean, p75, p90, max, and the fraction of incidents at
purity ≥ 0.5, ≥ 0.75, ≥ 0.90, = 1.0.

### Size distribution (§I)

min, median, mean, p75, p90, p95, max events per incident.

**Baseline shape, measured before the arms are compared:** current assembly emits 4–9
incidents of mean size 53–85 (max 254) with a pure-incident fraction of **0.00–0.12**.
Whether doubling the count is "fragmentation" or "useful separation" will be judged on
these distributions, not on the count.

---

## 6. Pareto dominance — declared (§Q)

Arm X **dominates** arm Y iff, across the scenario set, X is:

- **no worse** on campaign recall,
- **no worse** on contaminated events,
- **no worse** on W1 and W2,
- **no worse** on mean purity,

and **strictly better** on at least one. Ties on every axis ⇒ neither dominates.
Dominance is reported per scenario and in aggregate; an arm that wins on some scenarios
and loses on others is reported as **scenario-dependent (OUTCOME E)**, not forced into a
global winner.

---

## 7. Optional cost sensitivity — regimes declared before evaluation (§T)

Used **only** as a sensitivity analysis, never as the primary result.

```
cost = c_ev * events_in_incidents
     + c_inc * n_incidents
     + c_contam * contaminated_incidents
     + c_miss * campaigns_missed
```

Four regimes, fixed now, spanning plausible SOC economics:

| regime | c_ev | c_inc | c_contam | c_miss | reading |
|---|---|---|---|---|---|
| `R1_event_heavy` | 1.0 | 5 | 0 | 500 | reviewing events dominates |
| `R2_incident_heavy` | 0.1 | 50 | 0 | 500 | context-switching dominates |
| `R3_contamination_averse` | 0.5 | 10 | 25 | 500 | dirty incidents are expensive |
| `R4_miss_averse` | 0.5 | 10 | 5 | 5000 | a missed campaign dwarfs everything |

All four are reported. **No regime is chosen to make an arm win**; if the arms rank
differently across regimes, that disagreement *is* the finding.

---

## 8. Scenarios

**Single-campaign regression** (§K): `s1`, `s2`, `ot` on exact historical event sets.
**Multi-campaign** (§L): MC1, MC2, MC3, MC4, MC8.
**UNAVAILABLE, unchanged from Phases 7–8, not fabricated:** MC5 (shared user, distinct
host — attack identities are module constants) and MC7 (shared network infrastructure —
s1 has one external IP, both s2 campaigns have none).

**Adversarial suite** (§M): the 18 required boundary cases as deterministic fixtures,
each reporting A/B/C plus the expected semantic behaviour.

---

## 9. E-ACTOR-INFRA ablation (§O)

Five semantic variants analysed **for understanding only**, on development scenarios:
host-only; host + known distinct actor; host + ≥2 known distinct actors; host + actor
conflict; host + unknown actor. **The Phase 10 candidate remains `C1 + E-ACTOR-INFRA`**
— no production rule is selected from final-evaluation labels.

---

## 10. Predictions recorded before running

1. Detection is byte-identical across A/B/C in every scenario (asserted, not hoped).
2. Arm C's extra incidents are **benign-only** clusters — W8 rises while campaign
   fragmentation stays flat.
3. Arm C improves W3 and W4 (less benign material per malicious finding) and worsens
   W2 (more incidents per campaign).
4. Arm C's purity distribution improves at the top end (more pure incidents) while mean
   purity may fall, because splitting a big dirty incident creates several small dirty
   ones plus some clean ones.
5. C dominates B on contamination but not on W2, so **no global dominance** — expect
   OUTCOME B or E rather than A.
6. Ranking will differ between `R2_incident_heavy` and `R3_contamination_averse`.

If a prediction is wrong, it is reported as wrong.

---

## 11. Deliverables

`packages/research/assembly/v2_validation/` (metrics, workload, pareto, cost) ·
`scripts/phase10_{experiment,report}.py` · `tests/test_phase10_assembly_v2.py` (≥35) ·
`docs/research/PHASE10_ASSEMBLY_V2_VALIDATION.md` ·
`experiments/phase10/phase10_selection_manifest.json` (written before evaluation).

**No production code changes** (§U): `services/graph/incidents.py` is validated, not
modified.
