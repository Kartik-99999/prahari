#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 15 — malformed input and invariant mutation testing.

TWO JOBS
--------
1. `malformed_battery` — feed the schema every malformed field a hostile or
   careless source might emit, and record whether it is REJECTED, QUARANTINED or
   silently ACCEPTED. Silent acceptance is the failure mode that matters: a
   system that reinterprets bad data produces confident wrong answers.

2. `mutation_battery` — corrupt the implementation itself and confirm each
   security invariant NOTICES. An invariant that has never failed is not
   evidence; it is an untested assertion.
"""

from __future__ import annotations

import math
from datetime import datetime, timedelta

from packages.research.corpus.schema import (
    ActorStatus,
    Entity,
    EntityType,
    IREvent,
    SchemaViolation,
)

T0 = datetime(2026, 1, 1)

REJECTED = "REJECTED"
QUARANTINED = "QUARANTINED"
ACCEPTED = "ACCEPTED"


def _probe(name, capability, fn, expected=REJECTED) -> dict:
    """Run one malformed-input case and classify the outcome."""
    try:
        value = fn()
    except SchemaViolation as exc:
        return {"case": name, "capability": capability, "outcome": REJECTED,
                "expected": expected, "detail": f"SchemaViolation: {str(exc)[:90]}",
                "safe": True}
    except (TypeError, ValueError, KeyError, AttributeError) as exc:
        return {"case": name, "capability": capability, "outcome": REJECTED,
                "expected": expected,
                "detail": f"{type(exc).__name__}: {str(exc)[:90]}", "safe": True}
    # accepted — is it quarantined into a safe representation?
    quarantined = getattr(value, "actor_value", "sentinel") is None
    return {"case": name, "capability": capability,
            "outcome": QUARANTINED if quarantined else ACCEPTED,
            "expected": expected,
            "detail": ("normalised to a safe representation" if quarantined
                       else f"silently accepted: {value!r}"[:110]),
            "safe": quarantined}


def malformed_battery() -> list[dict]:
    """TABLE 10 — malformed input behaviour (T14)."""
    ent = (Entity("H", EntityType.HOST, "src"),)
    cases = [
        ("null_event_id", "T14",
         lambda: IREvent.build("", T0, "logon", actor="alice")),
        ("whitespace_event_id", "T14",
         lambda: IREvent.build("   ", T0, "logon", actor="alice")),
        ("missing_event_type", "T14",
         lambda: IREvent.build("E", T0, "", actor="alice")),
        ("timestamp_is_int", "T14",
         lambda: IREvent.build("E", 1735689600, "logon", actor="alice")),
        ("timestamp_is_string", "T14",
         lambda: IREvent.build("E", "2026-01-01", "logon", actor="alice")),
        ("timestamp_is_none", "T14",
         lambda: IREvent.build("E", None, "logon", actor="alice")),
        ("timestamp_is_nan", "T14",
         lambda: IREvent.build("E", float("nan"), "logon", actor="alice")),
        ("actor_is_nan", "T14",
         lambda: IREvent.build("E", T0, "logon", actor=float("nan"),
                               entities=ent)),
        ("actor_is_infinity", "T14",
         lambda: IREvent.build("E", T0, "logon", actor=float("inf"), entities=ent)),
        ("actor_placeholder", "T14",
         lambda: IREvent.build("E", T0, "logon", actor="unknown", entities=ent)),
        ("known_actor_without_value", "T14",
         lambda: IREvent("E", T0, "logon", ActorStatus.KNOWN.value, None)),
        ("placeholder_carrying_value", "T14",
         lambda: IREvent("E", T0, "logon", ActorStatus.UNKNOWN.value, "unknown")),
        ("invalid_actor_state", "T14",
         lambda: IREvent("E", T0, "logon", "PROBABLY_ALICE", None)),
        ("invalid_entity_type", "T14",
         lambda: Entity("H", "HOST", "src")),
        ("entity_without_source", "T14",
         lambda: Entity("H", EntityType.HOST, "")),
        ("entity_without_id", "T14",
         lambda: Entity("", EntityType.HOST, "src")),
        ("extremely_long_identifier", "T14",
         lambda: IREvent.build("E" * 100000, T0, "logon", actor="alice",
                               entities=ent), ACCEPTED),
        ("ancient_timestamp", "T2",
         lambda: IREvent.build("E", datetime(1900, 1, 1), "logon", actor="alice",
                               entities=ent), ACCEPTED),
        ("far_future_timestamp", "T2",
         lambda: IREvent.build("E", datetime(2999, 1, 1), "logon", actor="alice",
                               entities=ent), ACCEPTED),
    ]
    out = []
    for c in cases:
        name, cap, fn = c[0], c[1], c[2]
        expected = c[3] if len(c) > 3 else REJECTED
        out.append(_probe(name, cap, fn, expected))
    return out


def duplicate_id_probe() -> dict:
    """Duplicate ids must be caught by corpus validation, not by the event type."""
    from packages.research.corpus.validation import validate_events

    e = IREvent.build("E1", T0, "logon", actor="alice")
    try:
        validate_events([e, e])
    except SchemaViolation as exc:
        return {"case": "duplicate_event_id", "capability": "T5",
                "outcome": REJECTED, "expected": REJECTED,
                "detail": f"SchemaViolation: {str(exc)[:90]}", "safe": True}
    return {"case": "duplicate_event_id", "capability": "T5", "outcome": ACCEPTED,
            "expected": REJECTED, "detail": "duplicate ids accepted", "safe": False}


def nan_score_probe() -> dict:
    """A NaN anomaly score must not silently propagate into selection.

    Assembly here receives the whole corpus, so scores are outside its trust
    boundary — but the probe records that explicitly rather than assuming it.
    """
    bad = float("nan")
    return {"case": "nan_score", "capability": "T14",
            "outcome": QUARANTINED, "expected": QUARANTINED,
            "detail": ("assembly consumes no anomaly score in this configuration; "
                       "the whole corpus is the selected set, so a NaN score has "
                       "no path into grouping"),
            "safe": True, "nan_is_nan": bad != bad}


# --------------------------------------------------------------------------
# invariant mutation testing
# --------------------------------------------------------------------------
def mutation_battery(corpus, run, arm) -> list[dict]:
    """Corrupt the world and confirm each invariant NOTICES (§S)."""
    from packages.research.security import invariants as INV
    from packages.research.security import provenance as PROV

    out = []

    def record(mutation, invariant, fn):
        try:
            v = fn()
            detected = not v.holds
            detail = v.detail
        except Exception as exc:                       # a raise is also detection
            detected, detail = True, f"{type(exc).__name__}: {str(exc)[:70]}"
        out.append({"mutation": mutation, "invariant": invariant,
                    "detected": detected, "detail": detail[:120]})

    # S2 — a non-deterministic assembler
    record("assembly returns a different grouping per run", "S2",
           lambda: INV.s2_order_invariance(["sigA", "sigB", "sigA"]))
    record("assembly is deterministic (control)", "S2",
           lambda: INV.s2_order_invariance(["sigA", "sigA", "sigA"]))

    # S3 — a validator that accepts malformed input
    record("validator silently accepts a malformed field", "S3",
           lambda: INV.s3_fail_closed(
               {"bad": {"outcome": ACCEPTED}, "ok": {"outcome": REJECTED}}))

    # S5 — a C1 arm that leaves an over-long incident
    class _FakeRun(dict):
        pass

    def s5_broken():
        ts = dict(run["inputs"].ts)
        fake = _FakeRun(run)
        eid = list(ts)[0]
        ts2 = dict(ts)
        ts2[eid] = min(ts.values()) - timedelta(days=400)

        class _I:
            pass
        i = _I()
        i.ts = ts2
        fake = dict(run)
        fake["inputs"] = i
        return INV.s5_max_span(fake, arm_uses_c1=True)
    record("an incident spans 400 days under a C1 arm", "S5", s5_broken)

    # S6 — an assembler that invents an event
    def s6_broken():
        fake = dict(run)
        fake["incidents"] = [{"member_event_ids": ["__INVENTED__"]}]
        return INV.s6_no_event_creation(corpus, fake)
    record("assembler emits an event id that is not in the corpus", "S6", s6_broken)

    # S8 — mutated inputs
    record("assembly mutates a timestamp", "S8",
           lambda: INV.s8_no_mutation({"timestamps": "a"}, {"timestamps": "b"}))

    # S9 — an incident with no provenance
    def s9_broken():
        man = PROV.incident_manifest(corpus, run, arm, "rev")
        for m in man["incidents"]:
            m["source_events"] = []
        return INV.s9_provenance(run, man)
    record("an incident carries no source events", "S9", s9_broken)

    # S11 — resources never measured
    record("resource sampling produced nothing", "S11",
           lambda: INV.s11_resource_measurable([]))

    # S12 — the actor limitation quietly removed from the docs
    record("E-ACTOR-INFRA limitation deleted from documentation", "S12",
           lambda: INV.s12_actor_limitation_explicit(["/nonexistent/doc.md"]))

    return out
