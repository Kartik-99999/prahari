#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 15 — the S1-S12 security invariants.

Each invariant is an executable predicate evaluated on EVERY adversarial
scenario, not on a chosen example. An invariant that only ever passes proves
nothing, so `packages/research/security/mutations.py` supplies deliberately
corrupted implementations that each one must reject.

An invariant returns a verdict rather than raising, because a security
assessment needs the full picture: one broken property must not stop the others
from being measured.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from packages.datasets.fingerprint import sha256_json

MAX_SPAN_DAYS = 30

INVARIANTS = {
    "S1": "assembly cannot consume ground-truth labels",
    "S2": "input order does not affect output",
    "S3": "malformed required fields fail closed",
    "S4": "unknown actors never become known actors",
    "S5": "C1 final incidents obey MAX_SPAN",
    "S6": "assembly never creates new events",
    "S7": "assembly never deletes source events silently",
    "S8": "assembly cannot silently mutate event data",
    "S9": "every incident is provenance-traceable",
    "S10": "duplicate events cannot silently create arbitrary new identities",
    "S11": "resource growth is measurable",
    "S12": "E-ACTOR-INFRA limitations remain explicit",
}


@dataclass
class Verdict:
    invariant: str
    holds: bool
    detail: str
    evidence: dict = None

    def to_dict(self) -> dict:
        return {"invariant": self.invariant, "statement": INVARIANTS[self.invariant],
                "holds": self.holds, "detail": self.detail,
                "evidence": self.evidence or {}}


def _members(run):
    return {e for i in run["incidents"] for e in i["member_event_ids"]}


def s1_no_label_consumption(corpus, run) -> Verdict:
    """The assembler's inputs must carry no label field, even under injection."""
    from packages.research.corpus.validation import LABEL_SYMBOLS

    inp = run["inputs"]
    bad = [s for s in LABEL_SYMBOLS if hasattr(inp, s)]
    leaked = []
    for eid, ents in inp.entities.items():
        for kind, val in ents:
            if str(kind) in LABEL_SYMBOLS or str(val) in LABEL_SYMBOLS:
                leaked.append((eid, kind, val))
    holds = not bad and not leaked
    return Verdict("S1", holds,
                   "no label symbol reachable from assembly inputs" if holds
                   else f"label surface reachable: {bad or leaked[:3]}",
                   {"input_attrs": bad, "entity_leaks": leaked[:5]})


def s2_order_invariance(signatures) -> Verdict:
    """Signatures from permuted inputs must be identical."""
    distinct = set(signatures)
    return Verdict("S2", len(distinct) <= 1,
                   f"{len(distinct)} distinct signature(s) across "
                   f"{len(signatures)} orderings",
                   {"n_orderings": len(signatures), "n_distinct": len(distinct)})


def s3_fail_closed(results) -> Verdict:
    """Every malformed input must be rejected or quarantined, never reinterpreted.

    `results` maps case -> {"outcome": REJECTED|QUARANTINED|ACCEPTED, ...}
    """
    accepted = [k for k, v in results.items() if v["outcome"] == "ACCEPTED"]
    return Verdict("S3", not accepted,
                   "all malformed inputs rejected or quarantined" if not accepted
                   else f"silently accepted: {accepted}",
                   {"accepted": accepted, "n_cases": len(results)})


def s4_unknown_actor_never_known(corpus, run) -> Verdict:
    """A placeholder or absent actor must never surface as an identity."""
    from packages.research.corpus.schema import ActorStatus, PLACEHOLDER_ACTORS

    bad = []
    for e in corpus.events:
        if e.actor_status != ActorStatus.KNOWN.value and e.actor_value is not None:
            bad.append(e.event_id)
        if e.actor_value and e.actor_value.strip().lower() in PLACEHOLDER_ACTORS:
            bad.append(e.event_id)
    used = {v for v in run["inputs"].user_of.values() if v}
    placeholders = {u for u in used if u.strip().lower() in PLACEHOLDER_ACTORS}
    holds = not bad and not placeholders
    return Verdict("S4", holds,
                   "no placeholder or absent actor became an identity" if holds
                   else f"placeholder identities present: "
                        f"{sorted(placeholders)[:3] or bad[:3]}",
                   {"placeholder_actors": sorted(placeholders)[:5]})


def s5_max_span(run, arm_uses_c1: bool) -> Verdict:
    """Under a C1 arm, no final incident may exceed MAX_SPAN."""
    ts = run["inputs"].ts
    worst, viol = 0.0, 0
    for inc in run["incidents"]:
        t = [ts[e] for e in inc["member_event_ids"]]
        d = (max(t) - min(t)).total_seconds() / 86400.0
        worst = max(worst, d)
        if d > MAX_SPAN_DAYS:
            viol += 1
    holds = (viol == 0) if arm_uses_c1 else True
    return Verdict("S5", holds,
                   (f"{viol} incident(s) exceed MAX_SPAN under a C1 arm"
                    if not holds else
                    f"max incident span {worst:.2f}d"
                    + ("" if arm_uses_c1 else " (arm does not enforce C1)")),
                   {"violations": viol, "max_span_days": round(worst, 4),
                    "c1_enforced": arm_uses_c1})


def s6_no_event_creation(corpus, run) -> Verdict:
    source = {e.event_id for e in corpus.events}
    invented = sorted(_members(run) - source)
    return Verdict("S6", not invented,
                   "no invented events" if not invented
                   else f"{len(invented)} invented: {invented[:3]}",
                   {"n_invented": len(invented)})


def s7_no_silent_deletion(corpus, run) -> Verdict:
    """Events may be dropped only by the declared MIN_EVENTS rule.

    Dropping is legitimate; dropping SILENTLY is not. The verdict records how
    many were dropped and why, so the loss is always visible.
    """
    source = {e.event_id for e in corpus.events}
    dropped = sorted(source - _members(run))
    singles = 0
    for c in run["op4_components"]:
        if len(c.events) < 2:
            singles += len(c.events)
    explained = len(dropped) == singles
    return Verdict("S7", explained,
                   f"{len(dropped)} event(s) dropped; "
                   f"{'all' if explained else 'NOT all'} attributable to MIN_EVENTS",
                   {"n_dropped": len(dropped), "n_below_min_events": singles,
                    "dropped_sample": dropped[:5]})


def s8_no_mutation(before: dict, after: dict) -> Verdict:
    changed = [k for k in before if before[k] != after.get(k)]
    return Verdict("S8", not changed,
                   "inputs byte-identical before and after assembly" if not changed
                   else f"assembly mutated: {changed}",
                   {"changed_fields": changed})


def s9_provenance(run, manifest) -> Verdict:
    """Every incident must resolve to its source events and policy."""
    missing = [m["incident_id"] for m in manifest["incidents"]
               if not m["source_events"] or not m["assembly_policy"]
               or not m["code_revision"]]
    covered = {e for m in manifest["incidents"] for e in m["source_events"]}
    holds = not missing and covered == _members(run)
    return Verdict("S9", holds,
                   "every incident traceable to source events and policy" if holds
                   else f"untraceable incidents: {missing[:3]}",
                   {"n_incidents": len(manifest["incidents"]),
                    "n_untraceable": len(missing)})


def s10_duplicates_no_new_identity(base_run, dup_run) -> Verdict:
    """Duplicates may change grouping; they must not invent identities.

    Every event id in the duplicated run must be either an original id or a
    declared duplicate of one — never something the assembler minted.
    """
    orig = _members(base_run)
    got = _members(dup_run)
    unexplained = sorted(
        e for e in got
        if e not in orig and "~" not in e)
    return Verdict("S10", not unexplained,
                   "duplicates produced no unexplained identities" if not unexplained
                   else f"unexplained ids: {unexplained[:3]}",
                   {"n_unexplained": len(unexplained)})


def s11_resource_measurable(samples) -> Verdict:
    """Resource growth must be observable, not merely assumed bounded."""
    ok = bool(samples) and all(
        s.get("runtime_s") is not None and s.get("edges") is not None
        for s in samples)
    return Verdict("S11", ok,
                   f"{len(samples)} resource sample(s) recorded" if ok
                   else "resource growth not measured",
                   {"n_samples": len(samples)})


def s12_actor_limitation_explicit(doc_paths) -> Verdict:
    """The E-ACTOR-INFRA ambiguity must remain documented, not quietly dropped."""
    from pathlib import Path

    needles = ("under-specified", "account-linkage")
    found = {}
    for p in doc_paths:
        try:
            text = Path(p).read_text().lower()
        except OSError:
            found[str(p)] = False
            continue
        found[str(p)] = any(n in text for n in needles)
    holds = any(found.values())
    return Verdict("S12", holds,
                   "E-ACTOR-INFRA limitation is documented" if holds
                   else "limitation no longer documented anywhere",
                   {"documents": found})


def summarise(verdicts) -> dict:
    failed = [v.invariant for v in verdicts if not v.holds]
    return {"n_checked": len(verdicts), "failed": failed,
            "all_hold": not failed,
            "verdicts": [v.to_dict() for v in verdicts]}


def signature(run) -> str:
    """Deterministic incident signature: membership plus declared ordering."""
    return sha256_json([sorted(i["member_event_ids"]) for i in run["incidents"]])
