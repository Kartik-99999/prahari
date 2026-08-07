#!/usr/bin/env python3
"""PRAHARÍ SENTINEL — dataset status / verification CLI.

One command answers: what exists, what is missing, do the hashes match, which
adapter produced them, are the splits valid.

  status   fast — presence + raw hashes only
  verify   deep — canonicalize, split, fingerprint, run the validation battery
  lock     record the current fingerprints as the expected ones
  show     print one dataset's canonical summary + schema roles

Exit codes: 0 all good · 1 a validation failed or drift detected · 2 missing data
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.datasets.contract import DatasetStatus  # noqa: E402
from packages.datasets.fingerprint import fingerprint_dataset  # noqa: E402
from packages.datasets.registry import (  # noqa: E402
    LOCK_PATH,
    build_registry,
    load_lock,
    resolve_status,
    save_lock,
)
from packages.datasets.validation import validate_dataset  # noqa: E402

G, R, Y, D, X = "\033[32m", "\033[31m", "\033[33m", "\033[2m", "\033[0m"

COLOUR = {
    DatasetStatus.AVAILABLE_MATCHED.value: G,
    DatasetStatus.MISSING.value: Y,
    DatasetStatus.RAW_HASH_MISMATCH.value: R,
    DatasetStatus.ADAPTER_DRIFT.value: R,
    DatasetStatus.SPLIT_DRIFT.value: R,
    DatasetStatus.METRIC_DRIFT.value: R,
}


def _status_cell(s: str) -> str:
    return f"{COLOUR.get(s, '')}{s:<19}{X}"


def cmd_status(args) -> int:
    reg = build_registry()
    lock = load_lock()
    print(f"\n  {'dataset':<22}{'domain':<16}{'status':<19}{'files':<8}detail")
    print("  " + "-" * 100)
    worst = 0
    for did, ad in reg.items():
        st = resolve_status(ad, lock, deep=False)
        n_ok = sum(1 for a in st["artifacts"] if a["exists"])
        print(
            f"  {did:<22}{st['domain']:<16}{_status_cell(st['status'])}"
            f"{n_ok}/{len(st['artifacts']):<6}  {st['explanation'][:58]}"
        )
        if st["status"] == DatasetStatus.MISSING.value:
            worst = max(worst, 2)
        elif st["status"] != DatasetStatus.AVAILABLE_MATCHED.value:
            worst = max(worst, 1)
    print(f"\n  {D}lock: {LOCK_PATH if LOCK_PATH.exists() else 'not created yet'}{X}\n")
    return worst


def cmd_verify(args) -> int:
    reg = build_registry()
    if args.dataset:
        reg = {k: v for k, v in reg.items() if k in set(args.dataset)}
    lock = load_lock()
    rc = 0
    report = {}
    for did, ad in reg.items():
        print(f"\n{'=' * 78}\n  {did}\n{'=' * 78}")
        st = resolve_status(ad, lock, deep=False)
        if st["status"] == DatasetStatus.MISSING.value:
            print(f"  {Y}MISSING{X} — {st['explanation']}")
            for m in st.get("missing", [])[:6]:
                print(f"    absent: {m}")
            report[did] = {"status": st["status"], "explanation": st["explanation"]}
            rc = max(rc, 2)
            continue

        ds = ad.build()
        fp = fingerprint_dataset(ds).to_dict()
        deep = resolve_status(ad, lock, deep=True)
        val = validate_dataset(ds, adapter=ad, check_determinism=not args.fast)

        s = ds.summary()
        print(f"  records      : {s['n_records']:,}")
        print(f"  features     : {s['n_model_features']} model columns")
        print(f"  roles        : {', '.join(s['available_roles'])}")
        print(f"  timestamps   : {s['has_timestamps']}   entities: {s['has_entities']}")
        if s["label_balance"] is not None:
            print(f"  attack rate  : {s['label_balance']:.4f}")
        print(f"  split        : {ds.split.strategy} {ds.split.sizes}")
        print("  raw sha256   : "
              + ", ".join(f"{k}={v[:12]}" for k, v in fp['raw_sha256'].items()))
        print(f"  canonical    : {fp['canonical_sha256'][:32]}")
        print(f"  split sha256 : {fp['split_sha256'][:32]}")
        print(f"  schema sha256: {fp['feature_schema_sha256'][:32]}")
        print(f"  status       : {_status_cell(deep['status'])} {deep['explanation'][:60]}")

        print(f"\n  validation ({len(val.checks)} checks):")
        for c in val.checks:
            mark = f"{G}pass{X}" if c.ok else (f"{R}FAIL{X}" if c.severity == "error" else f"{Y}warn{X}")
            print(f"    {mark}  {c.name:<44} {c.detail[:52]}")

        if not val.passed:
            rc = max(rc, 1)
        if deep["status"] not in (DatasetStatus.AVAILABLE_MATCHED.value,):
            rc = max(rc, 1)
        report[did] = {
            "status": deep["status"],
            "explanation": deep["explanation"],
            "fingerprint": fp,
            "summary": s,
            "validation": val.to_dict(),
        }

    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(json.dumps(report, indent=2, default=str))
        print(f"\n  wrote {args.json}")
    print()
    return rc


def cmd_lock(args) -> int:
    reg = build_registry()
    lock = load_lock()
    changed = []
    for did, ad in reg.items():
        if not ad.available():
            print(f"  {Y}skip{X} {did} (missing raw artifacts)")
            continue
        ds = ad.build()
        fp = fingerprint_dataset(ds).to_dict()
        if lock.get(did) != fp:
            changed.append(did)
        lock[did] = fp
        print(f"  {G}locked{X} {did}  canonical={fp['canonical_sha256'][:16]} "
              f"split={fp['split_sha256'][:16]}")
    save_lock(lock)
    print(f"\n  wrote {LOCK_PATH}  ({len(changed)} entry/entries changed)\n")
    return 0


def cmd_show(args) -> int:
    reg = build_registry()
    ad = reg.get(args.dataset_id)
    if ad is None:
        print(f"unknown dataset {args.dataset_id!r}; have {list(reg)}", file=sys.stderr)
        return 2
    if not ad.available():
        print(f"{Y}MISSING{X}: {ad.missing_artifacts()}")
        return 2
    ds = ad.build()
    print(json.dumps(
        {
            "identity": ds.identity.to_dict(),
            "source": ds.source.to_dict(),
            "summary": ds.summary(),
            "notes": ds.notes,
            "schema": ds.schema.to_dict(),
            "split": ds.split.to_dict(include_assignments=False) if ds.split else None,
        },
        indent=2, default=str,
    ))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="PRAHARÍ SENTINEL dataset tooling.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("status", help="fast presence + raw hash check")
    p.set_defaults(fn=cmd_status)

    p = sub.add_parser("verify", help="deep canonicalize + fingerprint + validate")
    p.add_argument("--dataset", nargs="*", default=None)
    p.add_argument("--json", default="")
    p.add_argument("--fast", action="store_true", help="skip the determinism re-run")
    p.set_defaults(fn=cmd_verify)

    p = sub.add_parser("lock", help="record current fingerprints as expected")
    p.set_defaults(fn=cmd_lock)

    p = sub.add_parser("show", help="print one dataset's canonical summary")
    p.add_argument("dataset_id")
    p.set_defaults(fn=cmd_show)

    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
