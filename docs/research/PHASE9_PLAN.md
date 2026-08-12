# SENTINEL Phase 9 — Stage-1 Similarity Integrity: EXPERIMENTAL PLAN

**Branch** `sentinel-phase9-stage1-similarity` (from `sentinel-phase8-assembly-integrity` @ `72e42cf`)
**Written BEFORE implementing any candidate.** The rule in §5 is declared here and frozen.

**No new AI.** Deterministic, zero-parameter, label-free, no new dependency.
C1 MAX_SPAN is held **frozen** throughout — only stage-1 varies.

---

## 1. Stage-1, mapped exactly

Traced through `services/graph/fuse.py`.

**Fields entering stage 1** (`load_event_data`): `event_id`, `timestamp`, `activity`,
`actor.user`, `actor.host`, `process.{name,pid}`, `file.path`, `src.ip`, `dst.ip`.
Labels are never read.

**Entity extraction** — the only normalisation is host resolution and composite keys:

| kind | value | condition |
|---|---|---|
| `user` | `actor.user` | present |
| `host` | `actor.host` | present |
| `host` | `host_map.resolve_host(src.ip)` | resolves and differs from actor host |
| `process` | `{host}\|{pid}\|{name}` | `activity == "process"` |
| `file` | `{host}\|{path}` | `activity == "file"` |
| `extip` | `src.ip` / `dst.ip` | not internal |

**Active kinds** (`active_graph_kinds`): `{host, process, file, extip}`, **plus `user`**
when `external_anchor_fraction < 0.15` (INSIDER mode, auto-detected). Overridable by
`PRAHARI_INSIDER_FUSION`.

**Edge rule** (`build_similarity_graph`), per entity, over an inverted index:

```
edge(a,b) EXISTS  iff   share >= 1 active-kind entity e
                  AND   |t_a - t_b| <= WINDOW (48h)
                  AND   df(e) <= MAX_ENTITY_EVENTS (1500)
                  AND   weight > 0
weight(a,b) = SUM_over_shared_e idf(e) * exp(-dt_hours / 24)
idf(e)      = log(n_events / df(e))
```

### Semantics, as implemented (§I) — inspected, not inferred

- **OR-based.** *Any single* shared entity suffices. There is no AND requirement.
- **Unthresholded.** The only gate is `weight > 0`, and `idf > 0` for every entity not
  present in *literally every* event. **There is effectively no similarity threshold.**
- **IDF is computed and then not used for connectivity** — it modulates edge *weight*
  (which only PageRank consumes) but never edge *existence*.
- **Entity-agnostic.** A shared file, a shared workstation and a shared database server
  are treated identically.
- **Transitive** at OP2 via `connected_components` (Phase 8's D3, still unbounded).
- `MAX_ENTITY_EVENTS = 1500` is the sole breadth control and **never binds** on these
  scenarios (largest entity df is 921).

---

## 2. Measured root causes (diagnostic set: MC2, MC3)

MC2 and MC3 are the compositions §E *requires* root-causing, so they are the
**diagnostic set**, not held-out data. Held-out validation is s1/s2/OT + MC1/MC4/MC8,
which have not been inspected under any candidate.

| | MC2 | MC3 |
|---|---|---|
| selected events | 681 | 678 |
| stage-1 edges | 10 609 | 7 944 |
| edges touching a benign event | 9 892 (93%) | 7 765 (98%) |
| malicious intra-campaign edges | 336 | 135 |
| **malicious cross-campaign edges** | **381** | **44** |

**FIRST_CROSS_CAMPAIGN_EDGE**

- **MC2** — gap **0.00 h**, shared `{host DB-EXAMS, host WS05, user data.analyst}`.
- **MC3** — gap **3.83 h**, shared `{host DB-EXAMS}` **only**.

**Cross-campaign edges by shared-kind signature**

- **MC2**: `(host,user)` 264 · `(user,)` **82** · `(file,host,user)` 35
- **MC3**: `(host,)` **44 — 100%**

### The two are different problems

- **MC3 is a genuine defect.** Two campaigns with *disjoint users* and *different
  generators* are joined solely by a shared database server, `DB-EXAMS`.
- **MC2 is largely a composition artifact.** Both campaigns are the same generator at
  different seeds, so they share the same user (`data.analyst`), same workstation
  (`WS05`) and same target, simultaneously. Two campaigns that are *entity-identical
  and concurrent* are arguably one incident; no label-free rule can separate them, and
  it is not obvious an analyst would want them separated. This is recorded as
  **OUTCOME A for MC2** unless the evidence says otherwise.

### Why an IDF / discriminativeness gate is REJECTED before it is tried

| entity | df | idf | share of events |
|---|---|---|---|
| `host DB-EXAMS` (causes all MC3 cross edges) | 432 | **2.753** | 6.4% |
| `host WS01` (ordinary workstation) | 839 | 2.089 | 12.4% |
| `host WS04` (ordinary workstation) | 921 | 1.996 | 13.6% |
| `host FILESVR` (legitimate intra-campaign) | 10 | 6.523 | 0.1% |

**`DB-EXAMS` is MORE discriminative by IDF than ordinary benign workstations.** Any
IDF threshold that removed it would first remove far more legitimate connectivity.
Discriminativeness is not the discriminating signal, so this candidate is discarded on
the evidence rather than tuned.

---

## 3. Arms (§M)

| arm | stage-1 | stage-2 |
|---|---|---|
| **A** | current | current (unbounded transitive closure) |
| **B** | current | **C1 MAX_SPAN** (frozen from Phase 8) |
| **C** | **candidate** | **C1 MAX_SPAN** (frozen from Phase 8) |

A→B isolates Phase 8's correction; B→C isolates Phase 9's. Nothing else moves.

---

## 4. Controls

- **Relation ablation** (§J): drop `user`, `host`, `file`, `extip`, `process` in turn;
  report legitimate connectivity lost vs invalid connectivity removed.
- **Random / degree-preserving graph controls** (§K), carried forward from Phase 7 —
  no semantic claim about topology survives unless the real graph beats both.
- **Hub analysis** (§G): degree distribution, max/median degree, entity fan-out, and
  how many campaigns pass through each hub.
- **Edge-cut analysis** (§F): minimum edge set whose removal separates the campaigns —
  ground truth used for *analysis only*, never in the assembler.

---

## 5. DECLARED CANDIDATE RULE — frozen before held-out evaluation

**`E-ACTOR-INFRA`: a shared host alone does not bind two events with different actors.**

> An edge is **not created** when *all* of the following hold:
> 1. every shared entity is of kind `host`;
> 2. every such shared host is **multi-actor** — touched by ≥2 distinct users across
>    the corpus;
> 3. the two events have **different** `actor.user`, and both users are known.
>
> Any other shared kind (`user`, `file`, `process`, `extip`), a single-actor host, a
> shared actor, or an unknown actor leaves the edge untouched.

### Why this rule, from code and security semantics — not from test numbers

The rule is the **symmetric completion of an argument the codebase already makes**.
`GRAPH_KINDS` excludes `user` with this stated reason:

> *"connecting events by shared user would drag a compromised account's unrelated
> benign activity (e.g. admin.it's normal work on its home workstation) into the
> incident."*

The identical argument applies to a shared **server**: connecting events by a shared
multi-user host drags *other users'* unrelated activity into the incident. PRAHARÍ
makes the argument for actors and never makes it for infrastructure. Security
semantics agree: co-presence on a shared file server is not evidence that two
different people are running one campaign; co-presence of the *same* actor is.

The rule is deterministic, zero-parameter (no threshold to tune — "≥2 distinct users"
and "different actor" are both exact), label-free, and computable from fields already
extracted.

**Honest caveat recorded in advance:** on these scenarios almost every host has ≥2
distinct users (only `WS05` has 1), so condition (2) is close to inert and condition
(3) does the work. Both are kept because (2) is what makes the rule *mean* "shared
infrastructure" rather than merely "different people"; the report will state which
condition actually binds.

### Diagnostic-set effect, already measured (MC2/MC3 only)

| | cross-campaign edges removed | intra-campaign edges removed |
|---|---|---|
| MC3 | **44 / 44 (100%)** | **0 / 135** |
| MC2 | 0 / 381 | 0 / 336 |

MC2 is untouched because both sides share `data.analyst` — consistent with the
composition-artifact reading.

**No parameter is fitted, and the rule is frozen here.** Held-out scenarios
(s1/s2/OT, MC1, MC4, MC8) have not been evaluated under it.

---

## 6. Component compatibility (§P/§Q) — investigated, not assumed

Phase 8 fixed transitivity at OP4. The same question applies at OP2: should a new
event connect to an entire *component*, or only to the event it matches? This is
measured but **not** bundled into the candidate — mixing two corrections would make
attribution impossible, which §L forbids. If the evidence shows OP2 component
compatibility is needed on top of `E-ACTOR-INFRA`, it is reported as Phase 10 work.

---

## 7. Predictions recorded before running

1. MC3 cross-campaign merging is eliminated by `E-ACTOR-INFRA`.
2. MC2 is **unchanged** — no label-free rule separates entity-identical campaigns.
3. s1/s2/OT are unchanged or near-unchanged: single-campaign, single-actor attacks
   whose edges are not host-only-across-actors.
4. Relation ablation will show `host` removal destroys far more legitimate
   connectivity than it saves — i.e. blanket removal is worse than the targeted rule.
5. Some legitimate benign-to-malicious edges will be lost; contamination should fall.

If a prediction is wrong, it is reported as wrong.

---

## 8. Deliverables

`packages/research/assembly/stage1/` (edge explanation, taxonomy, candidate rule) ·
`scripts/phase9_{experiment,report}.py` · `tests/test_phase9_stage1_*.py` (≥35 tests) ·
`docs/research/PHASE9_STAGE1_SIMILARITY_INTEGRITY.md` ·
`experiments/phase9/phase9_selection_manifest.json` (written before test evaluation).
