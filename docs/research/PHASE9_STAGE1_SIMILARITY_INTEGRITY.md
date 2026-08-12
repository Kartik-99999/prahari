# SENTINEL Phase 9 — Stage-1 Similarity Integrity

**Branch** `sentinel-phase9-stage1-similarity` (from `sentinel-phase8-assembly-integrity` @ `72e42cf`)
**Status** complete · **64 new tests** · `make freeze-baseline` = **28 matched, 0 drifted, 0 blocked**
**New AI** none. Deterministic, zero-parameter, label-free, no new dependency.
**`services/graph/fuse.py` and `services/graph/incidents.py` are NOT modified.**

Plan and pre-declared rule: [`PHASE9_PLAN.md`](PHASE9_PLAN.md).

---

## 1. Stage-1 architecture

```
event fields: event_id, timestamp, activity, actor.user, actor.host,
              process.{name,pid}, file.path, src.ip, dst.ip     [no labels]
        |
   entity extraction (the only normalisation is host-map resolution
   and host-scoped composite keys for process/file)
        |
   active kinds = {host, process, file, extip}
                  + {user} iff external_anchor_fraction < 0.15  (INSIDER mode)
        |
   OP1  edge(a,b) iff  share >= 1 active-kind entity
                  AND  |dt| <= 48h
                  AND  df(entity) <= 1500
                  AND  weight > 0
        weight = SUM_shared idf(e) * exp(-dt/24h),  idf(e) = log(n/df(e))
        |
   OP2  connected_components  [transitive, unbounded — Phase 8 D3]
```

### Semantics, inspected rather than inferred (§I)

- **OR-based.** Any *single* shared entity suffices; there is no AND requirement.
- **Effectively unthresholded.** The only gate is `weight > 0`, and `idf > 0` for every
  entity not present in *literally every* event. **PRAHARÍ has no similarity
  threshold.**
- **IDF is computed and then never used for connectivity** — it modulates edge
  *weight*, which only PageRank consumes, never edge *existence*.
- **Entity-agnostic.** A shared file, a personal workstation and a multi-user database
  server are treated identically.
- `MAX_ENTITY_EVENTS = 1500` is the sole breadth control and **never binds** here
  (largest entity df is 921).
- A corollary worth pinning: an entity present in **100% of events** has `idf = 0` and
  creates **no edge at all**. Tested explicitly.

The research rebuild reproduces `build_similarity_graph` **edge-for-edge on all eight
scenarios** (TABLE 1, `== production? True`), so every number below is about PRAHARÍ's
real behaviour.

---

## 2. Edge taxonomy (TABLE 1)

| scenario | edges | user-only | host-only | extip-only | proc/file | multi | == prod |
|---|---|---|---|---|---|---|---|
| s1 | 96 973 | 0 | 96 624 | 0 | 0 | 349 | ✔ |
| s2 | 393 249 | 2 426 | 184 328 | 0 | 0 | 206 495 | ✔ |
| ot | 35 065 | 102 | 285 | 0 | 0 | 34 678 | ✔ |
| MC2 | 399 050 | 4 934 | 186 685 | 0 | 0 | 207 431 | ✔ |
| MC3 | 391 643 | 0 | 389 909 | 0 | 0 | 1 734 | ✔ |

`extip` and `process`/`file` never appear as the *sole* shared kind: connectivity is
carried almost entirely by **host**, with `user` added in INSIDER mode.

---

## 3. Root cause — and it is two different problems

### MC3 (TABLE 3) — a genuine defect

**FIRST_CROSS_CAMPAIGN_EDGE**: gap **3.83 h**, shared `{host DB-EXAMS}` **only**,
category `E2_host_only`, individually **legal** (there is no rule it could violate).

- 44 cross-campaign edges, **100% `E2_host_only`, 100% via `DB-EXAMS`**
- edge cut: **55 edges, every one host-only, dominant entity `host:DB-EXAMS` share 1.000**

Two campaigns with **disjoint users**, from **different generators**, are joined solely
because both touch one database server.

### MC2 (TABLE 2) — largely a composition artifact

**FIRST_CROSS_CAMPAIGN_EDGE**: gap **0.00 h**, shared `{host DB-EXAMS, host WS05,
user data.analyst}`.

- 381 cross-campaign edges: `E5_multiple_kinds` 299, `E1_user_only` 82
- edge cut: **1717 edges**, dominant entity `user:data.analyst` (95.1%)

Both campaigns are the same generator at different seeds — same user, same workstation,
same target, concurrently. They are **entity-identical**. No label-free rule can
separate them, and it is not obvious an analyst should want them separated. **OUTCOME A
for MC2.**

### Hub analysis (TABLE 6)

| scenario | max degree | median | bridging events | of which benign |
|---|---|---|---|---|
| MC2 | 75 | 26 | 214 | 124 |
| MC3 | 51 | 24 | 43 | 8 |
| MC1 / MC4 / MC8 | 60 / 53 / 51 | 24 / 27 / 24 | **0** | 0 |

**MC1, MC4 and MC8 have ZERO cross-campaign stage-1 edges.** Their campaigns are
temporally separated, so the merging Phase 8 found there was purely OP4 transitivity.
The stage-1 defect is confined to the *overlapping* compositions.

### An IDF gate was rejected on measurement, before being tried

`DB-EXAMS` (idf **2.753**) is **more** discriminative than ordinary benign workstations
`WS01` (2.089) and `WS04` (1.996). Any threshold removing it would first remove far
more legitimate connectivity. Discriminativeness is not the discriminating signal.

---

## 4. Relation ablation (TABLE 7)

MC3, the genuine defect:

| variant | edges | intra kept | cross kept | intra lost | cross removed |
|---|---|---|---|---|---|
| baseline | 7 944 | 135 | 44 | – | – |
| drop extip / file / process | 7 944 | 135 | 44 | 0 | 0 |
| **drop host** | **14** | **2** | 0 | **133** | 44 |
| **CANDIDATE E-ACTOR-INFRA** | 5 236 | **135** | **0** | **0** | **44** |

**Dropping `host` wholesale removes the 44 bad edges and destroys 133 of 135 legitimate
ones** — the graph collapses. The candidate removes **all 44 and zero legitimate
edges**. Prediction 4 confirmed.

### Topology controls (§K)

On MC3 the real graph carries 135 intra-campaign edges; a random rewire carries 31 and
a degree-preserving rewire 11. **Unlike Phase 7's fusion result, stage-1 topology here
IS semantic** — the real graph genuinely encodes campaign structure and beats both
controls decisively.

---

## 5. The candidate rule

**`E-ACTOR-INFRA`** (declared before held-out evaluation): an edge is **not created**
when (1) every shared entity is a `host`, (2) every such host is multi-actor (≥2
distinct users corpus-wide), and (3) the two events have different, known actors.

Derived from **code semantics**: `GRAPH_KINDS` excludes `user` because shared-actor
edges "would drag a compromised account's unrelated benign activity into the incident".
The identical argument for a shared **multi-user server** is never made. Zero-parameter,
label-free.

### It was insufficient on its own — and why (arm C)

Arm C removes ~2 700 edges on MC3 including **all 44 cross-campaign edges**, and
**changes no incident-level metric at all**. Direct measurement of the residual
connectivity explains it: under arm C the campaigns **are** separated in the similarity
graph (no path), and **stage 2 immediately re-merges them on the same shared host**.
`KEY_KINDS = {host, extip}` and OP3 applies **no actor test whatsoever**.

**The shared-infrastructure defect recurs verbatim one operation later.** Arm D applies
the *same declared argument* at OP3. Arm D was added **after** arm C was measured and is
labelled post-hoc throughout; it is the same rule at another operation, not a new rule
and not a tuned parameter.

---

## 6. Results (TABLES 8–11)

| scenario | arm | edges | inc | cov | merged | separation | contam |
|---|---|---|---|---|---|---|---|
| s1 | current | 1 880 | 4 | 1.000 | 0 | 1.00 | 38 |
| s1 | **D** | 1 404 | 8 | **1.000** | 0 | 1.00 | **10** |
| s2 | current | 9 678 | 8 | 1.000 | 0 | 1.00 | 180 |
| s2 | **D** | 7 016 | 15 | **1.000** | 0 | 1.00 | **141** |
| ot | current | 719 | 4 | 0.733 | 0 | 1.00 | 15 |
| ot | **D** | 719 | 5 | **0.733** | 0 | 1.00 | **4** |
| MC2 | current | 10 609 | 8 | 1.000 | 1 | 0.00 | 161 |
| MC2 | **D** | 8 178 | 15 | 1.000 | **1** | **0.00** | 128 |
| **MC3** | current | 7 944 | 8 | 1.000 | 1 | 0.00 | 159 |
| **MC3** | **D** | 5 236 | 16 | **1.000** | **0** | **1.00** | **105** |
| MC1 | current | 9 023 | 8 | 1.000 | 1 | 0.00 | 164 |
| MC1 | **D** | 6 634 | 16 | 1.000 | **0** | **1.00** | **131** |
| MC4 | current | 8 677 | 9 | 1.000 | 1 | 0.00 | 84 |
| MC4 | **D** | 5 344 | 17 | 1.000 | **0** | **1.00** | **14** |
| MC8 | current | 7 726 | 9 | 1.000 | 2 | 0.00 | 77 |
| MC8 | **D** | 4 820 | 19 | 1.000 | **0** | **1.00** | **12** |

### Fragmentation (TABLE 9) — the cost that did not materialise

**Per-campaign fragment counts and recall are IDENTICAL under every arm**, in every
scenario (A:f1, B:f1/f2, C:f2 as applicable; recall 1.000, OT 0.733). The incident-count
increase is **entirely the splitting of benign clusters**, not campaign fragmentation.

### Contamination (TABLE 10)

Falls everywhere, sharply where infrastructure edges dominated: **MC4 84 → 14 (−83%)**,
**MC8 77 → 12 (−84%)**, **s1 38 → 10 (−74%)**, **OT 15 → 4 (−73%)**.

### Regression (TABLE 11)

s1, s2 and OT keep **identical coverage, identical campaign recall and identical
weighted purity** under all four arms. Contamination *improves*. No single-campaign
scenario is damaged.

---

## 7. Required conclusions

1. **Does stage-1 create semantically invalid campaign connectivity?** **Yes**, in MC3:
   44 edges, all justified by one shared database server between disjoint actors.
2. **Why can campaigns connect before CAMPAIGN_WINDOW is consulted?** Because OP1 is an
   OR over shared entities with no threshold and no notion of what a host *is*, and OP2
   closes it transitively. The window is a stage-2 concept.
3. **What is the first invalid edge?** MC3: gap 3.83 h, shared `{host DB-EXAMS}` only,
   `E2_host_only`, and **individually legal** — no rule exists that it violates.
4. **Is the relation wrong, the rule too broad, or transitivity the defect?** All three
   contribute, and they are separable: the *relation* (`host`) is indispensable
   (dropping it destroys 133/135 legitimate edges); the *rule* is too broad (it ignores
   who the host belongs to); *transitivity* is Phase 8's defect and is unchanged here.
5. **Does the candidate fix MC3?** Only with the OP3 extension (arm D): separation
   0.00 → **1.00**. Stage-1 alone (arm C) is insufficient.
6. **Does it fix MC2?** **No**, and it should not be expected to — the campaigns are
   entity-identical. **OUTCOME A.**
7. **Does it fragment campaigns?** **No.** Per-campaign fragmentation and recall are
   identical to current everywhere.
8. **Does it change event detection or scores?** **No.** Same detector, same selection
   hash per run; assembly never touches scores.
9. **Does it reduce contamination?** **Yes**, by 73–84% on four scenarios.
10. **Is topology semantic at stage 1?** **Yes** — real 135 intra-campaign edges vs 31
    (random) and 11 (degree-preserving) on MC3. This is the opposite of Phase 7's
    finding about fusion operators, and the distinction matters: stage-1 *structure* is
    informative even though fusion *scoring* over it was not.
11. **Any label leakage?** **No.** `edges.py` never names a label and never imports the
    attribution module; asserted by AST tests.
12. **Is C1 preserved?** **Yes**, frozen and asserted; the OP3 guard can only *reduce*
    merging.

---

## 8. Outcome classification

| outcome | verdict |
|---|---|
| A — stage-1 sound, MC2/MC3 are generator artifacts | **YES for MC2 only** |
| **B** — a specific relation causes invalid connectivity | **YES — `host` across disjoint actors** |
| **C** — stage-1 is OR-connected and transitive | **YES — no threshold exists; OP2 closes transitively** |
| **D** — a benign/high-degree hub causes contamination | **YES — 124 of 214 MC2 bridging events are benign** |
| E — graph is only degree-driven | **NO — real topology beats both controls decisively** |
| F — a correction reduces legitimate campaign recall | **NO — recall unchanged everywhere** |
| **G** — multiple defects interact | **YES — OP1 breadth, OP2 transitivity and OP3 breadth are three separate defects** |

---

## 9. Production-v2 recommendation

**Recommend `E-ACTOR-INFRA` applied at BOTH OP1 and OP3, together with Phase 8's C1
MAX_SPAN, as the assembly-v2 candidate.** On the evidence it is:

- **effective** — the only measured stage-1 defect (MC3) is eliminated;
- **safe** — campaign recall and fragmentation unchanged in all eight scenarios;
- **beneficial beyond its target** — contamination down 73–84% on four scenarios;
- **cheap** — deterministic, zero-parameter, label-free, no new dependency.

**The cost is real and must be stated:** incident counts roughly double (s2 8→15,
MC8 9→19) as benign clusters split. Every added incident is smaller and purer, and no
campaign is split, but an analyst sees more items in the queue.

---

## 10. Remaining validation

- **Incident-count doubling needs an operational judgement**, not just a metric. Whether
  15 small incidents beat 8 large ones is a SOC workflow question this phase cannot
  settle.
- **The `≥2 distinct users` fan-out condition is nearly inert here** — every host except
  `WS05` has ≥2 users, so condition (3) does the work. On a corpus with many
  single-user servers the two conditions would diverge, and the rule is untested there.
- **MC2 remains merged**, correctly. If entity-identical concurrent campaigns must ever
  be separated, that requires evidence PRAHARÍ does not currently collect.
- **OP2 remains unbounded** (Phase 8's D3) — untouched by this phase.
- **Only synthetic campaigns**, and only one shared-infrastructure entity (`DB-EXAMS`).
- **`extip` is untested as a merge entity** — no scenario has two campaigns sharing an
  external IP (Phase 8 reported MC7 UNAVAILABLE).
- **Neo4j persistence and the console** were not exercised.

---

## 11. Artifacts, code and reproduction

| path | contents |
|---|---|
| `experiments/phase9/phase9_selection_manifest.json` | candidate frozen pre-evaluation |
| `experiments/phase9/{taxonomy,rootcause,ablation,compare,order_invariance}.json` | TABLES 1–12 |
| `packages/research/assembly/stage1/edges.py` | audit records, taxonomy, candidate rule, OP3 guard |
| `packages/research/assembly/stage1/attribution.py` | cross-campaign attribution, edge cuts, hubs (**analysis only**) |
| `scripts/phase9_{experiment,report}.py` | runners and TABLES 1–13 |
| `tests/test_phase9_stage1_similarity.py` | 64 gates |

```bash
make phase9-declare    # MUST run first
make phase9-taxonomy phase9-rootcause phase9-ablate phase9-compare phase9-order
make phase9-report
make freeze-baseline   # 28 matched, 0 drifted, 0 blocked
```

## 12. Verification status

| check | result |
|---|---|
| Phase 9 gates | **64 passed** |
| stage-1 rebuild == production | **True on all 8 scenarios** |
| `freeze-baseline` | **28 matched, 0 drifted, 0 blocked** |
| `baseline_v1.yaml` | untouched |
| `services/graph/{fuse,incidents}.py` | **unmodified** |
| label leakage | none (AST-asserted) |
| C1 MAX_SPAN | frozen and preserved |
| new AI / new dependency | none |
