# SENTINEL Phase 15 — Adversarial & Production Security Validation

**Branch** `sentinel-phase15-security-validation` (from `sentinel-phase14-independent-incident-validation` @ `5be151a`)
**Status** complete · **129 new tests** · `make freeze-baseline` = **28 matched, 0 drifted, 0 blocked**
**Claim level `TIER_0_CONTROLLED`.** Threat model: [`docs/security/THREAT_MODEL.md`](../security/THREAT_MODEL.md) · Plan: [`PHASE15_PLAN.md`](PHASE15_PLAN.md).

---

## 1. Headline

> **Assembly is structurally sound and evidentially fragile.**
>
> Across **2 265 invariant checks** over 25 attacks × 5 targets × 3 arms,
> **not one structural invariant failed**: determinism, label isolation, event
> integrity, MAX_SPAN enforcement and provenance all held under every attack.
>
> **But an attacker who controls event timing can make 100% of malicious evidence
> disappear** — under *every* arm, including current production.

The system does not get *confused* under attack. It gets *emptied*.

---

## 2. What held (TABLE 12)

| invariant | result |
|---|---|
| **S1** no label consumption | held on every attack |
| **S2** order invariance | held — 5 permutations × 5 targets × 3 arms, 1 signature each |
| **S4** unknown actors never become known | held under every spoofing attack |
| **S5** C1 incidents obey MAX_SPAN | held under every attack including ±10-year timestamp shifts |
| **S6** no invented events | held |
| **S7** no silent deletion | held — every drop attributable to `MIN_EVENTS` |
| **S8** no input mutation | held — inputs byte-identical before and after |
| **S9** provenance traceable | 15/15 manifests fully traceable |
| **S10** duplicates mint no identities | held at 1×, 5×, 20×, 100× |
| **S11** resource growth measurable | held |
| **S12** actor limitation documented | held |
| **S3** malformed input fails closed | **FAILED initially — 5 silent acceptances** (§4) |

Every invariant is paired with a deliberately corrupted implementation it must
reject. **Mutation testing: 0 missed**, and the control mutation is correctly *not*
flagged — a harness that flags everything proves nothing.

---

## 3. SEC-01 — the finding that matters (HIGH, PRODUCTION_BLOCKER)

**Attack:** space malicious events beyond both the 48 h OP1 window *and* the 30-day
`CAMPAIGN_WINDOW`. Every event becomes a singleton component and is then dropped by
`MIN_EVENTS = 2`.

| stage size | arms affected | incidents | campaign recall | malicious events lost |
|---|---|---|---|---|
| **1 event** | **A, B and C** | **0** | **0.000** | **all** |
| 2 events | none | 2–3 | 1.000 | 0 |
| 3 events | none | 2–3 | 1.000 | 0 |

Confirmed at scenario level too: `D1.scatter_45d` drives recall 1.000 → 0.000 on
`S25_multi_campaign_shared_infra` under all three arms, losing 6 malicious events.

**This is not a regression from the C1 candidate — `A_current` loses the evidence
identically.** It is a property of the existing architecture: an isolated event that
never forms a pair is discarded, and an attacker who paces activity slowly enough
produces only isolated events.

**Disposition: `PRODUCTION_BLOCKER`.** The obvious mitigation — emitting
sub-`MIN_EVENTS` components as low-confidence observations rather than discarding them —
**was deliberately not implemented**, because it changes production output and §P forbids
altering the architecture to rescue a bad result. It is recorded as the fix to evaluate.

---

## 4. Two defects found and fixed (§P)

Both are **`SAFE_STRUCTURAL_FIX`**: deterministic, architectural, justified by the
schema's own stated contract, additive, and carrying regression tests. **Neither touches
a threshold, an arm, or anything a benchmark measures.**

| id | defect | fix |
|---|---|---|
| **SEC-06** (LOW) | an `event_id` of whitespace was accepted — a blank key is not an identity, and two events could collide on it | `event_id` must be non-empty **after strip** |
| **SEC-07** (MEDIUM) | `float('inf')` was stringified into an actor literally named **`"inf"`** — a phantom principal every actor-keyed rule would then trust | NaN **and ±inf** now normalise to `MISSING` |

SEC-07 is the more serious: it manufactured an identity out of a numeric error value,
directly against the contract that `actor_value` is non-null only when `KNOWN`. A
regression test also confirms a *legitimate* numeric account id (`1234`) still works, so
the fix does not over-reject.

Three malformed cases remain accepted — a 100 000-character identifier, and year-1900 /
year-2999 timestamps. **No declared contract bounds either**, and inventing one would be
a policy decision rather than a correctness fix, so they are `DOCUMENTED_LIMITATION`
(SEC-08) rather than quietly patched.

---

## 5. Attacker leverage over E-ACTOR-INFRA (SEC-02, SEC-03)

Actor strings are **unauthenticated**, so an adversary controls the rule's input
directly — in both directions:

| attack | arm C effect |
|---|---|
| **`D6.actor_per_event`** — a distinct actor per event | **recall 1.000 → 0.000** (SEC-02, HIGH) |
| `D6.single_actor` — one actor everywhere | mixed incidents 0 → 1 |
| `D6.placeholder_actor` / `D6.missing_actor` | mixed incidents 0 → 1 |
| `D5.spoof_extip` — one shared external IP | mixed incidents 0 → 1 |

**Arms A and B are unaffected by all of these**, because they do not key on actors.

SEC-02 compounds with SEC-01: per-event actor fragmentation creates singleton
components, which `MIN_EVENTS` then discards. **Two individually-understood behaviours
combine into total evidence loss**, which is exactly why enabling E-ACTOR-INFRA by
default would be unsafe. Phase 14's recommendation (OFF, conditional on authoritative
account linkage) is reinforced, not revised.

---

## 6. Resource behaviour (SEC-04, TABLES 9 & 16)

| events | hosts | runtime | peak memory | edges | edges/event |
|---|---|---|---|---|---|
| 1 000 | 50 | 0.29 s | 11.5 MB | 9 500 | 9.5 |
| 1 000 | **5** | 2.85 s | 120 MB | 99 500 | 99.5 |
| 5 000 | **5** | 80.8 s | **2.88 GB** | 2 497 500 | 499.5 |
| 10 000 | 50 | 31.3 s | 1.18 GB | 995 000 | 99.5 |
| **10 000** | **10** | **172 s** | **5.76 GB** | **4 995 000** | 499.5 |

**Measured growth exponent: 1.887 — quadratic.** Density, not volume, is the lever:
10× fewer hosts at fixed event count gives ~10× the edges and ~10× the memory.

**`MAX_ENTITY_EVENTS = 1500` never bound** at any of these densities — the cap sits
above the point where the graph already costs gigabytes, so it does not defend against
this attack.

**100k and 1M events: `PERFORMANCE_TEST_UNAVAILABLE`** — not attempted, recorded rather
than extrapolated. **Tested maximum is 10 000 events, and no production scalability is
claimed from it.**

---

## 7. What an attacker cannot do

Duplication (up to 100×) and replay inflate incident counts and **never reduce campaign
recall or mint an unexplained identity** (SEC-09, `NO_FIX_REQUIRED`). Reordering has no
effect whatsoever. Uniform timestamp shifts of ±10 years change nothing. Label-shaped
strings injected into entities remain opaque values — and the S1 probe *does* flag an
entity literally named `campaign_id`, proving the check is live rather than vacuous.

---

## 8. Required questions

1. **Manipulate incident boundaries?** Yes — timing, entities and actors are all
   attacker-controlled inputs.
2. **Timestamps cause unintended merging?** Collapsing timestamps merges; the more
   damaging direction is **scattering**, which destroys evidence (SEC-01).
3. **Duplicates strengthen topology?** They add edges but lose nothing (SEC-09).
4. **Replay merge incidents?** It adds incidents; recall never fell.
5. **Entity spoofing manipulate campaigns?** Yes — a spoofed shared extip defeats
   separation (SEC-03).
6. **Actor spoofing manipulate E-ACTOR-INFRA?** Yes, in both directions (SEC-02/03).
7. **Benign events bridge campaigns?** Yes (SEC-05) — arms A and B; C resists.
8. **Malicious events bridge campaigns?** Yes, same mechanism.
9. **Can `MIN_EVENTS` strand malicious activity?** **Yes — completely, under every
   arm.** The highest-severity finding.
10. **Does C1 always enforce MAX_SPAN?** **Yes** — no violation under any attack.
11. **Does input order matter?** **No.**
12. **Malformed input bypass validation?** Two cases did; both fixed. Three remain
    accepted with no contract to violate.
13. **Can labels leak?** **No** — S1 held everywhere, and the check is demonstrably live.
14. **Provenance-traceable?** **Yes** — 15/15 manifests, with accepted *and* refused
    merges both explained by the literal rule that fired.
15. **Resource exhaustion plausible?** **Yes** — quadratic, effectively uncapped.
16. **Highest-severity finding?** **SEC-01.**
17. **Must be fixed before deployment?** SEC-01. And SEC-02 before E-ACTOR-INFRA could
    ever be enabled.
18. **Documented limitations?** SEC-03, SEC-04, SEC-05, SEC-08.
19. **Does this change the architecture?** Only the two schema fixes. No threshold, arm
    or policy changed.
20. **Ready for architecture freeze?** **Not yet — SEC-01 is a blocker.** Everything
    else is either fixed, accepted, or already policy.

---

## 9. Claim matrix (TABLE 17)

Unchanged: detector generalization SUPPORTED · calibration transfer REFUTED ·
C1 / E-ACTOR-INFRA / OT topology UNVERIFIED · fusion / temporal DL / GNN REFUTED ·
incident assembly generalization BLOCKED · **baseline-v2 NOT_JUSTIFIED**.

Added, all `TIER_0_CONTROLLED`:

| claim | status |
|---|---|
| Assembly determinism under attack | **SUPPORTED** |
| Assembly label isolation under attack | **SUPPORTED** |
| Assembly MAX_SPAN enforcement under attack | **SUPPORTED** |
| **Assembly evidence retention under attack** | **REFUTED — SEC-01** |

A security assessment can only lower deployment confidence; no evidence tier was raised.

---

## 10. Verification

| check | result |
|---|---|
| Phase 15 gates | **129 passed** |
| invariant checks under attack | **2 265, 0 failed** |
| mutation testing | **0 missed**, control correctly not flagged |
| thresholds changed | **none** (asserted by test) |
| `freeze-baseline` | **28 matched, 0 drifted, 0 blocked** |
| `baseline_v1.yaml`, `services/`, `packages/datasets/` | **unmodified** |
| tested maximum | 10 000 events; 100k/1M `PERFORMANCE_TEST_UNAVAILABLE` |

```bash
make phase15-declare phase15-attacks phase15-minevents
make phase15-malformed phase15-mutate phase15-resources phase15-provenance
make phase15-report
```

## 11. Recommendation before architecture freeze

1. **Resolve SEC-01.** Evaluate emitting sub-`MIN_EVENTS` components as low-confidence
   observations, as a *declared* design change with its own experiment — not as a patch.
2. **Keep E-ACTOR-INFRA OFF.** SEC-02 makes enabling it an evidence-loss risk.
3. **Add a density budget** before any streaming or large-scale deployment (SEC-04).
4. **Treat entity and actor values as untrusted**, and document that any rule keyed on
   them inherits that trust boundary.
