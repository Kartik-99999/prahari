#!/usr/bin/env python3
"""PRAHARÍ SENTINEL — additive manifest overlays.

`experiments/baseline_v1.yaml` is IMMUTABLE. But a claim declared `blocked`
because its dataset was absent must be able to become live once the dataset
exists — without editing v1, because editing the contract to make a result pass
is precisely the failure mode the contract exists to prevent.

An overlay is therefore strictly additive and strictly limited. It may:

  * flip an experiment's `status` from blocked to active
  * record WHY (`unblock_reason`) and what data justifies it (`requires_datasets`)
  * declare an evidence class for the experiment's claims

It may NOT, and the loader enforces this by comparing the claim tuples before
and after application:

  * change a published value
  * change a tolerance
  * add, remove or rename a claim
  * change the runner or its arguments

If an overlay attempts any of those, `apply_overlays` raises `OverlayViolation`.
The only legitimate way to change a published number is a new baseline_v2
manifest, which stands beside v1 rather than replacing it.
"""

from __future__ import annotations

import copy
from pathlib import Path

import yaml


class OverlayViolation(RuntimeError):
    """An overlay tried to change something it is not allowed to change."""


#: keys an overlay rule may set on an experiment
ALLOWED_RULE_KEYS = {
    "experiment_id",
    "set_status",
    "unblock_reason",
    "requires_datasets",
    "evidence",
    "note",
}

#: experiment fields an overlay may write
MUTABLE_EXPERIMENT_FIELDS = {
    "status",
    "blocked_reason",
    "unblock_reason",
    "requires_datasets",
    "evidence",
    "overlay_note",
    "overlay_source",
}


def _claim_signature(exp: dict) -> list[tuple]:
    """The part of an experiment an overlay must never alter."""
    return [
        (
            str(c.get("key")),
            float(c.get("published")),
            float(c.get("tolerance", 0.0)),
        )
        for c in exp.get("claims", [])
    ]


def _protected_signature(exp: dict) -> tuple:
    return (
        exp.get("id"),
        exp.get("runner"),
        yaml.safe_dump(exp.get("args", {}), sort_keys=True),
        tuple(_claim_signature(exp)),
    )


def load_overlays(paths: list[Path]) -> list[dict]:
    out = []
    for p in paths:
        p = Path(p)
        if not p.exists():
            continue
        doc = yaml.safe_load(p.read_text()) or {}
        doc["_path"] = str(p)
        out.append(doc)
    return out


def apply_overlays(spec: dict, overlays: list[dict]) -> tuple[dict, list[dict]]:
    """Return (patched spec, applied-rule log). Raises on any violation."""
    spec = copy.deepcopy(spec)
    by_id = {e["id"]: e for e in spec.get("experiments", [])}
    before = {eid: _protected_signature(e) for eid, e in by_id.items()}
    applied: list[dict] = []

    for ov in overlays:
        target_manifest = ov.get("overlay_for")
        target_version = ov.get("applies_to_manifest_version")
        if target_manifest and target_manifest != spec.get("manifest"):
            raise OverlayViolation(
                f"{ov.get('_path')}: overlay targets manifest "
                f"{target_manifest!r} but this is {spec.get('manifest')!r}"
            )
        if target_version and target_version != spec.get("version"):
            raise OverlayViolation(
                f"{ov.get('_path')}: overlay targets manifest version "
                f"{target_version!r} but this is {spec.get('version')!r}"
            )

        for rule in ov.get("rules", []):
            unknown = set(rule) - ALLOWED_RULE_KEYS
            if unknown:
                raise OverlayViolation(
                    f"{ov.get('_path')}: rule contains disallowed key(s) "
                    f"{sorted(unknown)} — overlays may not alter claim values"
                )
            eid = rule.get("experiment_id")
            exp = by_id.get(eid)
            if exp is None:
                raise OverlayViolation(
                    f"{ov.get('_path')}: unknown experiment_id {eid!r}"
                )

            if "set_status" in rule:
                new_status = rule["set_status"]
                if new_status not in ("active", "blocked"):
                    raise OverlayViolation(
                        f"{eid}: set_status must be 'active' or 'blocked', "
                        f"got {new_status!r}"
                    )
                exp["status"] = new_status
                if new_status == "active":
                    exp.pop("blocked_reason", None)
            for k in ("unblock_reason", "requires_datasets", "evidence", "note"):
                if k in rule:
                    exp["overlay_note" if k == "note" else k] = rule[k]
            exp["overlay_source"] = ov.get("_path")

            applied.append(
                {
                    "overlay": ov.get("_path"),
                    "experiment_id": eid,
                    "set_status": rule.get("set_status"),
                    "reason": rule.get("unblock_reason", ""),
                }
            )

    # --- the guard: nothing protected may have moved -----------------------
    for eid, exp in by_id.items():
        after = _protected_signature(exp)
        if after != before[eid]:
            raise OverlayViolation(
                f"{eid}: an overlay modified a protected field "
                "(published value, tolerance, claim set, runner or args). "
                "Overlays are additive only — to change a published number, "
                "add baseline_v2.yaml instead of rewriting v1."
            )
        stray = set(exp) - (
            set(before_keys(exp)) | MUTABLE_EXPERIMENT_FIELDS
        )
        if stray:
            raise OverlayViolation(f"{eid}: overlay introduced unknown field(s) {sorted(stray)}")

    return spec, applied


def before_keys(exp: dict) -> set:
    """Fields a manifest experiment is allowed to have natively."""
    return {
        "id",
        "description",
        "runner",
        "args",
        "source",
        "claims",
        "status",
        "blocked_reason",
        "artifact_derived",
        "evidence",
    }
