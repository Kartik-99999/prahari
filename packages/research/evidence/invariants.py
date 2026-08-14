#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 16 — R1-R12 invariants and the two tradeoff metrics.

EVIDENCE_LOSS and FALSE_LINKAGE are computed here and NEVER combined. Summing
them would let a mitigation hide a correctness regression behind a recall gain,
which is precisely the failure mode P2 exists to prevent.

Ground truth enters ONLY in this module, and only after both assembly and the
evidence layer have produced their output.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

MAX_SPAN_DAYS = 30

INVARIANTS = {
    "R1": "sparse malicious events cannot be silently deleted for being below MIN_EVENTS",
    "R2": "evidence retention cannot create an incident by itself",
    "R3": "evidence retention cannot merge two incidents",
    "R4": "evidence retention cannot mutate source events",
    "R5": "evidence retention remains deterministic",
    "R6": "evidence retention remains provenance-traceable",
    "R7": "ground-truth labels remain inaccessible",
    "R8": "duplicate events cannot create unlimited evidence records",
    "R9": "evidence storage is bounded",
    "R10": "C1 MAX_SPAN remains enforced for actual incidents",
    "R11": "E-ACTOR-INFRA remains OFF unless explicitly selected",
    "R12": "no mitigation may silently change existing incident semantics",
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


# --------------------------------------------------------------------------
# the two metrics — reported separately, always
# --------------------------------------------------------------------------
def evidence_loss(corpus, retention, malicious: set) -> dict:
    """Malicious events visible in NEITHER an incident NOR any evidence record."""
    present = {e.event_id for e in corpus.events} & malicious
    in_incidents = {e for i in retention.incidents for e in i["member_event_ids"]}
    retained = retention.retained_event_ids()
    lost = sorted(present - retained)
    orphaned = sorted((present & retained) - in_incidents)
    return {
        "malicious_present": len(present),
        "malicious_in_incidents": len(present & in_incidents),
        "malicious_orphaned": len(orphaned),
        "malicious_lost": len(lost),
        "evidence_loss_rate": round(len(lost) / max(1, len(present)), 5),
        "lost_sample": lost[:5],
    }


def false_linkage(retention, campaign_of: dict, malicious: set,
                  expected_incidents: int | None = None) -> dict:
    """Wrong INCIDENT-level linkage. Evidence records are excluded by design.

    Evidence creates no linkage of any kind, so it cannot appear here — which is
    exactly why the architecture separates the two.
    """
    contamination = merges = 0
    campaigns_seen = set()
    for inc in retention.incidents:
        members = inc["member_event_ids"]
        camps = {campaign_of[e] for e in members if e in campaign_of}
        mal = [e for e in members if e in malicious]
        if camps:
            contamination += len(members) - len(mal)
            campaigns_seen |= camps
        if len(camps) > 1:
            merges += 1
    n_inc = len(retention.incidents)
    false_sep = (max(0, n_inc - expected_incidents)
                 if expected_incidents is not None else 0)
    total = contamination + merges + false_sep
    return {
        "cross_campaign_contamination": contamination,
        "false_merges": merges,
        "false_separations": false_sep,
        "false_linkage_total": total,
        "campaigns_reached": len(campaigns_seen),
    }


# --------------------------------------------------------------------------
# R1-R12
# --------------------------------------------------------------------------
def r1_no_silent_deletion(corpus, retention, malicious: set) -> Verdict:
    loss = evidence_loss(corpus, retention, malicious)
    holds = loss["malicious_lost"] == 0
    return Verdict("R1", holds,
                   f"{loss['malicious_lost']} malicious event(s) invisible"
                   if not holds else "no malicious event is invisible", loss)


def r2_no_incident_creation(base_run, retention) -> Verdict:
    n0, n1 = len(base_run["incidents"]), len(retention.incidents)
    return Verdict("R2", n0 == n1,
                   f"incident count {n0} -> {n1}",
                   {"base": n0, "after": n1})


def r3_no_incident_merging(base_run, retention) -> Verdict:
    base = {tuple(sorted(i["member_event_ids"])) for i in base_run["incidents"]}
    got = {tuple(sorted(i["member_event_ids"])) for i in retention.incidents}
    return Verdict("R3", base == got,
                   "incident membership unchanged" if base == got
                   else "incident membership altered",
                   {"n_base": len(base), "n_after": len(got)})


def r4_no_source_mutation(before: dict, after: dict) -> Verdict:
    changed = [k for k in before if before[k] != after.get(k)]
    return Verdict("R4", not changed,
                   "source events unchanged" if not changed
                   else f"mutated: {changed}", {"changed": changed})


def r5_deterministic(signatures) -> Verdict:
    d = set(signatures)
    return Verdict("R5", len(d) <= 1,
                   f"{len(d)} distinct evidence signature(s) over "
                   f"{len(signatures)} runs", {"n_distinct": len(d)})


def r6_provenance(retention) -> Verdict:
    missing = []
    for o in retention.orphans:
        if not o.provenance or not o.reason or not o.event_ids:
            missing.append(o.event_ids)
    for r in retention.relations:
        if not r.provenance:
            missing.append((r.event_a, r.event_b))
    if retention.queue:
        for o in retention.queue.records:
            if not o.provenance:
                missing.append(o.event_ids)
    return Verdict("R6", not missing,
                   "every evidence record carries provenance" if not missing
                   else f"{len(missing)} record(s) without provenance",
                   {"n_missing": len(missing)})


def r7_no_label_access(module_path=None) -> Verdict:
    """Static: the evidence layer must never name a label symbol.

    `module_path` exists so the mutation harness can aim this at a deliberately
    poisoned module and demonstrate the guard fires. A check that has only ever
    been run against clean code proves nothing.
    """
    import ast
    from pathlib import Path

    from packages.research.corpus.validation import LABEL_SYMBOLS

    target = Path(module_path) if module_path else Path(__file__).with_name("layer.py")
    src = target.read_text()
    bad = []
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Name) and node.id in LABEL_SYMBOLS:
            bad.append(node.id)
        if isinstance(node, ast.Attribute) and node.attr in LABEL_SYMBOLS:
            bad.append(node.attr)
        if isinstance(node, ast.Constant) and node.value in LABEL_SYMBOLS:
            bad.append(str(node.value))
    return Verdict("R7", not bad,
                   f"{target.name} names no label symbol" if not bad
                   else f"label symbols present in {target.name}: {sorted(set(bad))}",
                   {"module": target.name, "symbols": sorted(set(bad))})


def r8_duplicate_resistance(base_retention, dup_retention,
                            duplication_factor: int) -> Verdict:
    """Evidence records must not scale with duplication volume.

    A store that grows linearly with re-emitted events is an amplification
    primitive, so the check is that growth is sublinear in the factor.
    """
    b = base_retention.evidence_record_count()
    d = dup_retention.evidence_record_count()
    ratio = d / max(1, b)
    holds = ratio < duplication_factor
    return Verdict("R8", holds,
                   f"evidence records {b} -> {d} under {duplication_factor}x "
                   f"duplication (ratio {ratio:.2f})",
                   {"base": b, "duplicated": d, "ratio": round(ratio, 3),
                    "factor": duplication_factor})


def r9_bounded(retention) -> Verdict:
    if retention.queue is None:
        n = retention.evidence_record_count()
        from packages.research.evidence.layer import MAX_RECORDS

        return Verdict("R9", n <= MAX_RECORDS,
                       f"{n} evidence record(s) against a {MAX_RECORDS} bound",
                       {"n": n, "bound": MAX_RECORDS})
    q = retention.queue
    ok = q.size <= q.max_records
    return Verdict("R9", ok,
                   (f"queue size {q.size} within bound {q.max_records}" if ok
                    else f"queue size {q.size} EXCEEDS bound {q.max_records}"),
                   q.to_dict())


def r10_max_span(retention, ts, arm_uses_c1: bool) -> Verdict:
    worst, viol = 0.0, 0
    for inc in retention.incidents:
        t = [ts[e] for e in inc["member_event_ids"]]
        d = (max(t) - min(t)).total_seconds() / 86400.0
        worst = max(worst, d)
        if d > MAX_SPAN_DAYS:
            viol += 1
    holds = (viol == 0) if arm_uses_c1 else True
    return Verdict("R10", holds,
                   f"{viol} incident(s) exceed MAX_SPAN" if not holds
                   else f"max incident span {worst:.2f}d",
                   {"violations": viol, "max_span_days": round(worst, 4)})


def r11_actor_infra_off(arm_name: str, selected: bool) -> Verdict:
    on = "actor_infra" in arm_name
    holds = (not on) or selected
    return Verdict("R11", holds,
                   f"arm={arm_name} explicitly selected={selected}",
                   {"arm": arm_name, "explicit": selected})


def r12_semantics_unchanged(base_run, retention) -> Verdict:
    from packages.research.evidence.layer import EvidenceViolation, \
        assert_incidents_unchanged

    try:
        assert_incidents_unchanged(base_run, retention)
    except EvidenceViolation as exc:
        return Verdict("R12", False, str(exc)[:110], {})
    return Verdict("R12", True, "incident semantics identical to the base run", {})


def summarise(verdicts) -> dict:
    failed = sorted({v.invariant for v in verdicts if not v.holds})
    return {"n_checked": len(verdicts), "failed": failed,
            "all_hold": not failed}


def signature(retention) -> str:
    """Deterministic signature of the EVIDENCE output (not the incidents)."""
    from packages.datasets.fingerprint import sha256_json

    return sha256_json({
        "orphans": [o.to_dict() for o in retention.orphans],
        "relations": [r.to_dict() for r in retention.relations],
        "queue": ([o.to_dict() for o in retention.queue.records]
                  if retention.queue else None),
    })
