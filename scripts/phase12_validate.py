#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 12 — validate the corpus contract and lock artefacts.

  python scripts/phase12_validate.py

Renders every declared synthetic scenario, enforces the contract on it, verifies
that no label can reach the production path, and locks the Phase 13
pre-registration by hash.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.datasets.fingerprint import sha256_file  # noqa: E402
from packages.research.corpus import synthetic as SYN  # noqa: E402
from packages.research.corpus.provenance import Tier, assert_not_overclaimed  # noqa: E402
from packages.research.corpus.schema import SchemaViolation  # noqa: E402
from packages.research.corpus.validation import (  # noqa: E402
    LABEL_SYMBOLS,
    assert_module_label_free,
    corpus_fingerprint,
    validate_events,
    validate_ground_truth,
    write_corpus,
)

OUT = _REPO_ROOT / "experiments" / "phase12"
CORPUS_DIR = OUT / "synthetic_ir"
PREREG = _REPO_ROOT / "experiments" / "phase13_preregistration.yaml"

#: The ASSEMBLY production path: code that decides how events are grouped. These
#: must never name a label symbol.
#:
#: `corpus/schema.py` and `corpus/validation.py` are deliberately NOT listed:
#: they DEFINE the Campaign / Incident / GroundTruth types and must name those
#: fields to declare them. They are evaluation-side schema, not the assembler.
#: The guarantee that matters for them is structural and is checked separately —
#: an IREvent has no label attribute at all.
PRODUCTION_PATH = (
    "packages/research/assembly/invariants.py",
    "packages/research/assembly/stage1/edges.py",
)

#: Evaluation-side modules that legitimately name label fields because they
#: DEFINE or PRODUCE ground truth. Listing them here documents the exemption
#: rather than leaving it implicit; the guarantee that protects them is
#: structural (an IREvent has no label attribute) and is asserted separately.
GROUND_TRUTH_SIDE = (
    "packages/research/corpus/schema.py",
    "packages/research/corpus/validation.py",
    "packages/research/corpus/synthetic.py",
)


def main() -> int:
    print("\n  rendering and validating the TIER 0 synthetic IR corpus")
    print(f"  {'scenario':<34}{'events':>8}{'mal':>6}{'camp':>6}{'inc':>5}"
          f"{'actors KNOWN/MISS/UNK':>24}{'span d':>9}")
    rows, failures = {}, []
    for sid, spec in sorted(SYN.SCENARIOS.items()):
        try:
            corpus, gt = SYN.render(spec)
            ve = validate_events(corpus.events)
            vg = validate_ground_truth(gt, corpus.events)
        except SchemaViolation as exc:
            failures.append((sid, str(exc)))
            print(f"  {sid:<34}  CONTRACT VIOLATION: {exc}")
            continue
        if vg["n_campaigns"] != spec.expected_campaigns:
            failures.append((sid, f"expected {spec.expected_campaigns} campaigns, "
                                  f"got {vg['n_campaigns']}"))
        paths = write_corpus(corpus, gt, CORPUS_DIR / sid)
        a = ve["actor_states"]
        rows[sid] = {"spec": spec.to_dict(), "events": ve, "ground_truth": vg,
                     "fingerprint": corpus_fingerprint(corpus.events, gt),
                     "paths": paths, "tier": corpus.provenance.tier.value}
        print(f"  {sid:<34}{ve['n_events']:>8}{vg['n_malicious']:>6}"
              f"{vg['n_campaigns']:>6}{vg['n_incidents']:>5}"
              f"{a['KNOWN']:>10}/{a['MISSING']}/{a['UNKNOWN']:<10}"
              f"{ve['span_days']:>9.2f}")

    print(f"\n  contract violations: {len(failures)}")
    for sid, why in failures:
        print(f"    {sid}: {why}")

    # ---- tier honesty -----------------------------------------------------
    corpus, _gt = SYN.render(next(iter(SYN.SCENARIOS.values())))
    overclaim_blocked = False
    try:
        assert_not_overclaimed(corpus.provenance, "external validation of C1")
    except SchemaViolation:
        overclaim_blocked = True
    print(f"  TIER_0 overclaim rejected: {overclaim_blocked}")

    # ---- label leakage ----------------------------------------------------
    leaks = []
    for rel in PRODUCTION_PATH:
        try:
            assert_module_label_free(_REPO_ROOT / rel)
        except Exception as exc:
            leaks.append(f"{rel}: {exc}")
    print(f"  assembly-path label leakage: {len(leaks)} "
          f"({'CLEAN' if not leaks else leaks})")

    # structural guarantee: an event cannot carry a label even by accident
    sample = corpus.events[0]
    carried = sorted(s_ for s_ in LABEL_SYMBOLS if hasattr(sample, s_))
    print(f"  IREvent label fields: {carried or 'NONE (structurally label-free)'}")
    if carried:
        leaks.append(f"IREvent carries {carried}")

    # ---- preregistration lock --------------------------------------------
    prereg_sha = sha256_file(PREREG)
    lock = {"file": str(PREREG.relative_to(_REPO_ROOT)), "sha256": prereg_sha,
            "policy": ("IMMUTABLE — amendments are new files, never edits. A test "
                       "asserts this hash still matches.")}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "preregistration.lock.json").write_text(json.dumps(lock, indent=2))
    print(f"  phase13 preregistration sha256: {prereg_sha[:32]}…  (locked)")

    (OUT / "corpus_validation.json").write_text(json.dumps({
        "scenarios": rows,
        "n_scenarios": len(rows),
        "contract_violations": failures,
        "tier": Tier.TIER_0_SYNTHETIC.value,
        "tier_overclaim_rejected": overclaim_blocked,
        "assembly_path_checked": list(PRODUCTION_PATH),
        "ground_truth_side_exempt": list(GROUND_TRUTH_SIDE),
        "label_symbols_guarded": sorted(LABEL_SYMBOLS),
        "label_leakage": leaks,
        "preregistration": lock,
        "honesty_note": ("this corpus SATISFIES the Phase 12 contract, which "
                         "proves the contract is satisfiable — it is TIER_0 and "
                         "is not evidence that PRAHARÍ generalizes"),
    }, indent=2, default=str))
    print(f"\n  wrote {OUT/'corpus_validation.json'}")
    print(f"  corpora written under {CORPUS_DIR}\n")
    return 1 if (failures or leaks or not overclaim_blocked) else 0


if __name__ == "__main__":
    raise SystemExit(main())
