# Phase 3 — Topology attribution

**Blueprint reference:** PRAHARÍ SENTINEL Phase 3.
**Branch:** `sentinel-phase3-topology` · **Baseline:** `baseline-v1` @ `796adbf`
**Status:** complete. `freeze-baseline` remains 28 matched / 0 drifted / 0 blocked.

> **Headline — answer B, with a large piece of C.**
> Relational topology carries genuine information in **exactly one** of the four
> domains tested: **OT/Modbus**. On the APT scenario the graph's contribution is
> **indistinguishable from a randomly rewired graph of the same size**, and on
> the insider scenario it is indistinguishable from a degree-preserving random
> graph *and costs 38% of the incident precision*. The GNN's headline gains are
> mostly **nonlinear representation**, not topology.
>
> The original spike's insider result (31/45 → 45/45) reproduces — but a random
> graph reproduces it too, at **better precision**.

---

## 1. Research question

Does relational topology provide detection information that cannot be explained
by node attributes, nonlinear representation capacity, degree statistics, random
connectivity, anomaly-score leakage, or threshold changes?

This phase is **not** about finding the strongest GNN. It is about whether the
graph itself is useful. The prescribed decision rule:

| Observation | Conclusion |
|---|---|
| G2 ≫ G1 **and** G2 ≫ G4 | meaningful relational topology contributes |
| G2 ≈ G1 | the gain is nonlinear representation capacity |
| G2 ≈ G4 (or ≈ G3) | topology is not semantically useful |
| G2 < G1 | graph propagation is actively harmful |

## 2. Experimental matrix

| arm | adjacency | isolates |
|---|---|---|
| **G0** | none (plain MLP code path) | nonlinear representation without topology |
| **G1** | identity | neural capacity (control for G2) |
| **G2** | the real graph | learned relational contribution |
| **G3** | random rewire, same edge count and node types | does mere connectivity help? |
| **G4** | degree-preserving double-edge swap | degree statistics vs semantics |
| **G5** | one relation family removed | which relations carry information |
| **G6** | edge timestamps permuted | temporal graph structure |
| **G7** | real graph, `anomaly_score` withheld | is the GNN rediscovering the existing detector? |
| **G8** | existing PRAHARÍ anomaly-lift PageRank | the incumbent fusion |

**Capacity is held constant.** G0–G7 share identical hidden dims, layers,
activation, optimiser, epochs, loss, seeds and feature set. Only the adjacency
matrix changes. G1 and G2 are parameter-identical by construction, which is what
makes "G2 vs G1" a topology comparison rather than a capacity one.

A deliberate consistency check confirms the harness: **G0 and G1 produce
numerically identical scores** (verified to 1e-5 in the test suite and exactly
equal in every scenario), because propagating through the identity matrix is a
no-op. The graph code path adds nothing by itself.

**Seeds:** 42, 1, 7, 13, 2024 for every neural arm.

## 3. Frozen downstream

TAU (0.90), PR_ALPHA (0.85), DECAY_TAU_HOURS, `GRAPH_KINDS`, incident assembly,
incident scoring, the UEBA features and the UEBA model are **all untouched** — a
test asserts their exact values. The only thing that varies across G0–G8 is the
fusion representation, so any difference in incident metrics is attributable to
topology.

**A structural note on the frozen mode:** PRAHARÍ's `fused_score` is
percentile-ranked by construction, so `fused >= TAU` always selects the top 10%
of events. Alert *volume* at the frozen operating point is therefore identical
across all arms by design; what changes is the *composition* of those alerts.
This is why the frozen comparison is reported through incident recall/precision
rather than alert count, and why the Phase 2 calibration failure mode cannot
occur here (Table 5).

## 4. Graph construction

### PRAHARÍ scenarios — the existing topology, unchanged

`services.graph.fuse.build_similarity_graph` is used **as-is**: nodes are
events, edges join events sharing an entity within 48 h, weighted by IDF ×
temporal decay. Rebuilding it differently would answer a different question.
Edges are *typed* by which entity kinds the two events share, so relation
families can be ablated.

Reproduces the frozen edge counts exactly: s1 96 973 · s2 393 249 · OT 35 065.

| scenario | nodes | edges | mode | dominant relations |
|---|---|---|---|---|
| s1 APT | 2 128 | 96 973 | external | `host` 96 624, `file+host` 347, `extip+host` 2 |
| s2 insider | 6 762 | 393 249 | insider | `host+user` 204 763, `host` 184 328, `user` 2 426 |
| OT Modbus | 1 330 | 35 065 | insider | `host+user` 34 678, `host` 285, `user` 102 |

### TON_IoT — typed bipartite event↔entity

An event-similarity graph is **infeasible** here: one source IP carries 61 633 of
the 211 043 events, which alone would be ~1.9 × 10⁹ edges. The bipartite
event↔entity form expresses the same relational information (two events sharing
an entity are two hops apart) in ~6 × 10⁵ edges. Relations: `HAS_SRC`,
`HAS_DST`, `USES_SERVICE`.

`USES_SERVICE` is deliberately included as an **attribute-derived** relation:
ablating it tests whether apparent "topology" value is really attribute
similarity wearing a graph costume.

**TON_IoT has no timestamps** (established in Phase 1), so **G6 is reported as
`GRAPH_EXPERIMENT_UNAVAILABLE`** there rather than fabricated.

## 5. Topology leakage controls

`assert_topology_clean` rejects any graph whose relation types, node types,
feature columns or construction config look ground-truth-derived, using
token-level matching (never substrings — the Phase 1 `dns_qclass` lesson).
PRAHARÍ's own `assert_no_leakage` is re-run on the node feature set.

Tests inject a deliberate `gt_malicious_link` edge and a `SAME_LABEL` relation
type; both must raise `TopologyLeakage`. Phase 3 fails loudly, never silently
drops.

## 6. Results — PRAHARÍ scenarios (5 seeds)

### 6.1 All arms

| scenario | arm | ROC-AUC | PR-AUC | fair R@1% | incident recall | incident precision |
|---|---|---|---|---|---|---|
| **OT** | G8 PageRank | 0.8029 | 0.0531 | 0.000 | 4/30 | 0.800 |
| | G0/G1 no-topology | 0.8066 ± 0.019 | 0.2818 | 0.327 | 20.6/30 | 0.357 |
| | **G2 real** | **0.9603 ± 0.001** | **0.3815** | 0.233 | **25.0/30** | 0.391 |
| | G3 random | 0.8374 ± 0.009 | 0.2765 | **0.460** | 22.0/30 | 0.451 |
| | G4 degree-preserving | 0.8333 ± 0.018 | 0.2794 | 0.453 | 21.8/30 | 0.443 |
| | G7 real, no anomaly | 0.9627 | 0.3833 | 0.233 | 25.0/30 | 0.370 |
| **s1 APT** | G8 PageRank | 0.9509 | 0.2389 | 0.308 | 13/13 | 0.217 |
| | G0/G1 no-topology | 0.8542 ± 0.013 | 0.3811 | 0.569 | 10.8/13 | 0.202 |
| | G2 real | 0.9970 ± 0.000 | 0.7568 | 0.892 | 13.0/13 | 0.215 |
| | **G3 random** | **0.9970 ± 0.000** | **0.7744** | **0.923** | 13.0/13 | **0.269** |
| | G4 degree-preserving | 0.9377 ± 0.021 | 0.7262 | 0.846 | 12.0/13 | 0.238 |
| | G7 real, no anomaly | 0.9970 | 0.7606 | 0.877 | 13.0/13 | 0.216 |
| **s2 insider** | G8 PageRank | 0.9150 | 0.1005 | 0.133 | 31/45 | 0.215 |
| | G0/G1 no-topology | 0.9786 ± 0.007 | 0.3071 | 0.329 | 44.6/45 | 0.236 |
| | G2 real | 0.9948 ± 0.000 | 0.3668 | 1.000 | 45.0/45 | 0.137 |
| | G3 random | 0.9954 | 0.3921 | 1.000 | 45.0/45 | **0.219** |
| | **G4 degree-preserving** | **0.9955** | **0.3966** | 1.000 | 45.0/45 | **0.219** |
| | G7 real, no anomaly | 0.9948 | 0.3690 | 0.942 | 45.0/45 | 0.147 |

### 6.2 The causal comparison

| scenario | metric | G1 identity | G2 real | G4 deg-preserve | G2−G1 | G2−G4 | verdict |
|---|---|---|---|---|---|---|---|
| **OT** | ROC-AUC | 0.8066 | 0.9603 | 0.8333 | **+0.1536** | **+0.1269** | **topology contributes** |
| | PR-AUC | 0.2818 | 0.3815 | 0.2794 | +0.0997 | +0.1021 | **topology contributes** |
| | incident recall | 20.6 | 25.0 | 21.8 | +4.4 | +3.2 | **topology contributes** |
| | fair R@1% | 0.327 | 0.233 | 0.453 | −0.093 | −0.220 | topology *hurts* at strict FPR |
| **s1** | ROC-AUC | 0.8542 | 0.9970 | 0.9377 | +0.1428 | +0.0593 | vs random: **no effect** |
| | PR-AUC | 0.3811 | 0.7568 | 0.7262 | +0.3757 | +0.0306 | ≈ degree-preserving |
| | fair R@1% | 0.569 | 0.892 | 0.846 | +0.323 | +0.046 | ≈ degree-preserving |
| **s2** | ROC-AUC | 0.9786 | 0.9948 | 0.9955 | +0.0162 | **−0.0007** | ≈ degree-preserving |
| | PR-AUC | 0.3071 | 0.3668 | 0.3966 | +0.0597 | **−0.0298** | ≈ degree-preserving |
| | incident recall | 44.6 | 45.0 | 45.0 | +0.4 | 0.0 | ≈ identity (capacity) |

> **Note on this table's verdict column:** it applies the prescribed rule using
> only G1 and G4. That rule is incomplete — it does not see the *random* control.
> On s1 it therefore reports "topology contributes" where G3 shows the effect is
> entirely reproducible with a random graph. Table 7 (§6.8) applies the corrected
> test against the **best** control and is the verdict of record.

**Reading this honestly:**

* **OT is the only domain where real topology beats both controls.** +0.154 ROC
  over identity and +0.127 over a degree-preserving rewire, with 25.0 vs 21.8
  malicious events recovered — far outside seed variance (sd ≤ 0.018).
* **On s1 the real graph is statistically indistinguishable from a RANDOM
  graph** (0.9970 vs 0.9970), and the random graph is *better* on PR-AUC (0.774
  vs 0.757) and incident precision (0.269 vs 0.215). The large G2−G1 gap is real
  but it measures **connectivity/smoothing**, not semantic structure: any graph
  of that size and degree profile delivers it.
* **On s2 there is no topology effect at all.** G2 ≈ G3 ≈ G4 within 0.0007 ROC,
  and G4 is nominally *higher*. The real graph is the **worst** of the three on
  incident precision (0.137 vs 0.219).
* **G7 ≈ G2 everywhere.** Withholding `anomaly_score` changes ROC by ≤ 0.0024, so
  the graph model is **not** simply rediscovering the existing UEBA signal — one
  hypothesis that can be cleanly rejected.

### 6.3 TON_IoT (public dataset, rebalanced to 10% attack, 5 seeds)

40 598 nodes · 102 990 edges · bipartite event↔entity.

| arm | ROC-AUC | PR-AUC | fair R@1% | P@1% |
|---|---|---|---|---|
| G0/G1 no-topology | 0.8792 ± 0.0107 | **0.3715** | 0.044 | 0.328 |
| **G2 real** | **0.8809 ± 0.0037** | 0.3291 | 0.031 | 0.253 |
| G3 random | 0.8495 ± 0.0024 | 0.3333 | 0.017 | 0.161 |
| G4 degree-preserving | 0.8202 ± 0.0071 | 0.3187 | 0.046 | 0.339 |
| G5 − `HAS_DST` | 0.8716 | 0.3300 | 0.072 | 0.423 |
| G5 − `HAS_SRC` | 0.8437 | 0.3004 | 0.031 | 0.253 |
| **G5 − `USES_SERVICE`** | **0.8947 ± 0.0027** | 0.3606 | 0.033 | 0.270 |

**G2 − G1 = +0.0017, against a seed sd of 0.0107 — no topology effect.** The
real graph is also *worse* than the no-graph control on PR-AUC (0.329 vs 0.372).

The most telling row is the last: **removing `USES_SERVICE` — the deliberately
attribute-derived relation — produces the best result of any arm.** Edges built
from attribute similarity are not topology; they are noise that dilutes the two
genuine entity relations.

### 6.4 Edge-type ablations and corruption (Table 3)

| scenario | variant | ROC-AUC | PR-AUC | incident recall | edges |
|---|---|---|---|---|---|
| **OT** | full graph | 0.9603 | 0.3815 | 25.0 | 35 065 |
| | − `host` | 0.9467 | **0.5217** | **27.7** | **102** |
| | − `user` | 0.7493 | 0.2617 | 14.3 | 285 |
| | delete 50% edges | 0.9598 | 0.3455 | 25.0 | 17 606 |
| | **permute edge types** | **0.9603** | 0.3819 | 25.0 | 35 065 |
| **s1** | full graph | 0.9970 | 0.7568 | 13.0 | 96 973 |
| | − `extip` (the C2 anchor) | 0.9960 | 0.7142 | 13.0 | 96 971 |
| | delete 50% edges | 0.9938 | 0.6195 | 13.0 | 48 727 |
| | **permute edge types** | **0.9970** | 0.7640 | 13.0 | 96 973 |
| **s2** | full graph | 0.9948 | 0.3668 | 45.0 | 393 249 |
| | − `host` | 0.9916 | **0.6423** | 45.0 | **2 426** |
| | − `user` | 0.8732 | 0.0647 | 33.3 | 184 680 |
| | delete 50% edges | 0.9926 | 0.2924 | 45.0 | 196 620 |
| | **permute edge types** | **0.9948** | 0.3666 | 45.0 | 393 249 |

Three findings, each independently damaging to the "topology is semantic" story:

1. **Permuting edge types changes nothing, anywhere.** Keeping the exact wiring
   and shuffling which relation label each edge carries leaves ROC identical to
   four decimal places in all three scenarios. **Relation semantics carry no
   information** in the current construction — only the wiring pattern does.
2. **The graph is massively redundant.** Deleting half the edges costs 0.0005
   ROC on OT and 0.0022 on s2, and does not change incident recall at all.
3. **The dominant relation family is diluting the signal.** `host` accounts for
   99.7% of OT edges and 47% of s2 edges; removing it **improves PR-AUC from
   0.382 → 0.522 (OT) and 0.367 → 0.642 (s2)**, and improves OT incident recall
   from 25.0 → 27.7 — on 102 edges instead of 35 065. The load-bearing family is
   `user`: removing it collapses OT to 0.749 and s2 incident recall to 33.3.

This is directly actionable for PRAHARÍ independently of any GNN: the
similarity graph is dominated by an uninformative host-co-occurrence family.

### 6.5 Operational trade-off (Table 4, FROZEN downstream)

| scenario | arm | malicious found | top incident | false positives | precision |
|---|---|---|---|---|---|
| OT | G8 PageRank | 4.0/30 | 5 | 1 | 0.800 |
| OT | G0/G1 no-topology | 20.6/30 | 58 | 38 | 0.357 |
| OT | **G2 real** | **25.0/30** | 64 | 39 | 0.391 |
| OT | G3 random | 22.0/30 | 49 | 27 | 0.451 |
| s1 | G2 real | 13.0/13 | 60 | 47 | 0.215 |
| s1 | **G3 random** | 13.0/13 | **48** | **35** | **0.269** |
| s2 | G8 PageRank | 31.0/45 | 144 | 113 | 0.215 |
| s2 | G2 real | 45.0/45 | 328 | 283 | 0.137 |
| s2 | **G3 random** | 45.0/45 | **205** | **160** | **0.219** |

On OT the real graph buys **+3 malicious events for +12 false positives** over
the random control — a defensible trade. On s1 and s2 it buys **nothing** and
costs 12 and 123 extra false positives respectively.

### 6.6 Calibration (Table 5) — the Phase 2 failure does not recur

| requested FPR | actual FPR (all arms) | note |
|---|---|---|
| 0.001 | 0.0015 | |
| 0.010 | 0.0100 | exact |
| 0.050 | 0.0500 | exact |

Because PRAHARÍ's `fused_score` is percentile-ranked, thresholds transfer
exactly — unlike Phase 2, where raw reconstruction errors under-alerted 20×.
ECE (0.478) and Brier (0.320) are identical across arms for the same reason:
they measure the rank transform, not the model, and are reported for
completeness rather than as a discriminator.

### 6.7 Efficiency (Table 6)

| arm | params | train (s) — OT / s2 | inference (s) | nodes/s |
|---|---|---|---|---|
| G8 PageRank | 0 | 0.0 | — | — |
| G0 no-graph | 3 793 | 0.10 / 0.6 | 0.0001 | 9.8 M |
| G1 identity | 3 793 | 0.18 / 0.9 | 0.0003 | 5.1 M |
| G2 real | 3 793 | 1.21 / 12.4 | 0.0018 | 750 k |
| G3 random | 3 793 | 1.26 / 12.6 | 0.0018 | 732 k |
| G4 degree-preserving | 3 793 | 1.39 / 13.0 | 0.0020 | 672 k |

**Parameter counts are identical across G0–G4**, which is what makes the
comparison a topology comparison. Message passing costs ~12× the training time
and ~13× the inference time of the no-graph control (G7 has 3 696 parameters,
one fewer input column, because `anomaly_score` is withheld).

### 6.8 Domain verdict (Table 7)

Measured against the **best** control, not merely identity — comparing only to
identity would credit topology for smoothing that a random graph also provides.

| domain | G1 identity | G3 random | G4 degree | G2 real | G2 − best control | verdict |
|---|---|---|---|---|---|---|
| **PRAHARÍ OT/Modbus** | 0.8066 | 0.8374 | 0.8333 | **0.9603** | **+0.1228** | **topology HELPS** |
| PRAHARÍ APT (lateral) | 0.8542 | 0.9970 | 0.9377 | 0.9970 | +0.0000 | no topology effect |
| PRAHARÍ insider | 0.9786 | 0.9954 | 0.9955 | 0.9948 | −0.0007 | no topology effect |
| TON_IoT (public) | 0.8792 | 0.8495 | 0.8202 | 0.8809 | +0.0017 | no topology effect |

**One domain out of four.**


## 7. The precision problem, stated formally

The original spike raised insider recall 31/45 → 45/45. Phase 3 reproduces that
and quantifies the cost, at the **frozen** operating point:

| scenario | arm | malicious found | top incident size | false positives | precision |
|---|---|---|---|---|---|
| s2 | G8 PageRank (incumbent) | 31/45 | 144 | 113 | 0.215 |
| s2 | G2 real graph | **45/45** | 328 | 283 | **0.137** |
| s2 | G3 random graph | **45/45** | 205 | 160 | **0.219** |
| s2 | G4 degree-preserving | **45/45** | 206 | 161 | **0.219** |

The +14 malicious events are real. But they are **not** delivered by topology —
a random graph delivers the same 45/45 while keeping precision at the
incumbent's level. Choosing the *real* graph costs **123 additional false positives for zero
additional detections**.

That is the single most consequential finding in this phase: the spike's
headline number was correct and its attribution was wrong.

## 8. Answers to the ten required questions

1. **Does topology add information?** Yes, but only in one of four domains
   (OT/Modbus). Elsewhere the effect is within the random-graph control.
2. **Beyond nonlinear representation?** On OT yes (+0.154 ROC over identity). On
   s2 barely (+0.016), and on s1 the apparent +0.143 collapses to zero once
   compared against a random graph rather than against identity.
3. **Beyond degree statistics?** On OT yes (+0.127 over degree-preserving). On s1
   and s2 no — degree-preserving rewiring matches or beats the real graph.
4. **Which relation types matter?** The `user` family is load-bearing (removing
   it collapses OT to 0.749 ROC and s2 incident recall to 33.3). The dominant
   `host` family is *diluting*: removing it improves PR-AUC 0.382→0.522 on OT
   and 0.367→0.642 on s2. And **permuting edge types changes nothing at all**,
   so relation *semantics* carry no information in the current construction —
   only the wiring does.
5. **In which domains?** OT/Modbus only. Not the APT, not the insider case, and
   TON_IoT could not be evaluated under this objective (§9).
6. **Operational metrics or only ROC?** OT gains hold at the incident level
   (25.0 vs 20.6 recovered) but **reverse** at strict FPR (fair R@1% 0.233 vs
   0.327). ROC alone would have badly overstated it.
7. **False-positive cost?** On s2, ~124 extra false positives for zero extra
   detections versus a random graph (§7).
8. **Does the graph earn its complexity?** **Only on OT.** Elsewhere a random
   adjacency — or no adjacency plus a better-calibrated score — is as good or
   better.
9. **Is the current GCN sufficient?** Yes for the question asked. It cleanly
   separated the hypotheses; nothing in these results is limited by model class.
10. **Should Phase 4 add a more sophisticated architecture?** **No.** The
    governing rule was "do not build a more advanced GNN until the experiment
    proves the graph itself is useful." It proved useful in one narrow domain,
    where the correct next step is to understand *why*, not to add attention.

## 9. Negative and null results

1. **s1: real graph ≈ random graph** (0.9970 vs 0.9970). Topology semantics
   contribute nothing detectable on the APT scenario.
2. **s2: real graph ≈ degree-preserving rewire**, and worse on precision.
3. **s2/s1: the real graph costs precision** relative to random controls.
4. **G8, the incumbent PageRank fusion, is beaten on recall by every neural arm
   including the no-graph control** — the neural gain is representation, not
   fusion topology.
5. **OT's topology gain reverses at strict FPR**: better ROC and incident
   recall, worse recall at a 1% false-positive budget (0.233 vs 0.460 random).
6. **Permuting edge types changed nothing in any scenario** — relation
   semantics are not being used.
7. **Half the edges can be deleted with almost no effect** (ROC −0.0005 on OT,
   −0.0022 on s2): the graph is massively redundant.
8. **TON_IoT's public distribution is unusable for unsupervised reconstruction**
   at its native 76.3% attack rate (§10).

## 10. Limitations

1. **TON_IoT's public distribution is 76.3% attack.** Unsupervised
   reconstruction assumes anomalies are rare; at 76% prevalence the autoencoder
   learns the attack manifold and reconstruction error becomes *anti*-correlated
   with the label (ROC 0.21–0.29 for **every** arm including the no-graph
   control). A declared, hashed rebalancing to a realistic prevalence is
   therefore used for the primary TON_IoT table, and the unbalanced result is
   reported as a caveat rather than hidden.
2. **Three of four domains are PRAHARÍ's own synthetic scenarios**, with 13, 45
   and 30 malicious events. Effect sizes are reported with seed sd, but no
   significance is claimed from such counts.
3. **One graph construction per dataset.** A different edge definition might
   carry more signal; this phase asks whether PRAHARÍ's *existing* topology is
   useful, not whether some topology could be.
4. **Transductive fusion.** The GCN scores the whole event graph at once, as
   PageRank fusion does. No inductive/streaming claim is made.
5. **G6 is only available on PRAHARÍ scenarios**; TON_IoT lacks timestamps.

## 11. Recommendation for Phase 4

1. **Do not add GAT/HGT/TGN/Graph-Transformer.** The precondition set for this
   phase — prove the graph is useful — was met in one domain only, and adding
   attention cannot fix a graph whose semantics are indistinguishable from
   random in the other three.
2. **Investigate the OT result specifically.** It is the one place topology
   demonstrably carries information. Understand *which* Modbus relationships
   matter (Table 3) before generalising.
3. **Fix the precision problem before any recall claim.** The insider recall win
   is available from a random graph at 0.219 precision; the real graph delivers
   the same recall at 0.137. Any shipped fusion must be compared against a
   random-adjacency control, not against identity.
4. **Retire "GNN improves fusion" as a claim.** The defensible statement is:
   *deep attribute reconstruction improves weak-signal recovery; relational
   topology adds to it only in OT.*
5. **Carry the random-graph control forward permanently.** Identity is too weak
   a baseline: it makes any smoothing look like topology.

## 12. Reproduce

```bash
pip install -e '.[research]'
make phase3-prahari      # G0-G4, G7, G8 across s1/s2/OT, 5 seeds
make phase3-corrupt      # G5 edge-type ablations, deletion sweep, G6
make phase3-ton          # TON_IoT bipartite graph arms
make phase3-report       # the seven tables
make freeze-baseline     # still 28 matched / 0 drifted / 0 blocked
make test                # full suite
```

Per-run immutable manifests in `experiments/phase3/runs/` (git revision, graph
and edge hashes, node/edge counts, feature fingerprint, model and train config,
seed, library versions).
