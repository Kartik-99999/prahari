#!/usr/bin/env python3
"""PRAHARÍ SENTINEL — dataset acquisition.

Downloads the public datasets SENTINEL evaluates on, into the gitignored
`data/benchmark/` tree. Raw data is NEVER committed.

Each download is verified against `experiments/datasets/fingerprints.lock.json`
when a hash is recorded, so a silently-changed mirror is caught at fetch time
rather than surfacing later as an unexplained metric movement.

  python scripts/fetch_datasets.py cicids2017
  python scripts/fetch_datasets.py ton_iot hai
  python scripts/fetch_datasets.py --all --verify-only

LICENCES (see docs/research/PHASE1_DATASET_FOUNDATION.md):
  CIC-IDS-2017  UNB, research use with citation      — not redistributable
  TON_IoT       UNSW Canberra, research use          — not redistributable
  HAI 21.03     CC BY-SA 4.0                         — redistributable
"""

from __future__ import annotations

import argparse
import sys
import urllib.request
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.datasets.adapters.base import data_root  # noqa: E402
from packages.datasets.fingerprint import sha256_file  # noqa: E402

HF_CIC = "https://huggingface.co/datasets/c01dsnap/CIC-IDS2017/resolve/main"
HF_TON = "https://huggingface.co/datasets/codymlewis/TON_IoT_network/resolve/main"
GH_HAI = "https://raw.githubusercontent.com/icsdataset/hai/master/hai-21.03"

DATASETS: dict[str, dict] = {
    "cicids2017": {
        "subdir": "cicids2017",
        "licence": "UNB — research use with citation; NOT redistributable",
        "files": {
            "Friday-PortScan.csv":
                f"{HF_CIC}/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv?download=true",
            "Friday-DDoS.csv":
                f"{HF_CIC}/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv?download=true",
        },
    },
    "ton_iot": {
        "subdir": "ton_iot",
        "licence": "UNSW Canberra — academic/research use with citation; NOT redistributable",
        "files": {"train_test_network.csv": f"{HF_TON}/train_test_network.csv"},
    },
    "hai": {
        "subdir": "hai_21_03",
        "licence": "CC BY-SA 4.0 — redistributable with attribution",
        "files": {
            f"{stem}.csv.gz": f"{GH_HAI}/{stem}.csv.gz"
            for stem in ("train1", "test1", "test2", "test3", "test4", "test5")
        },
    },
}


def _expected_hashes() -> dict[str, str]:
    """logical filename -> sha256, from the fingerprint lock."""
    from packages.datasets.registry import load_lock

    out: dict[str, str] = {}
    for entry in load_lock().values():
        for name, h in (entry.get("raw_sha256") or {}).items():
            if h:
                out[name] = h
    return out


def fetch(name: str, *, verify_only: bool = False, force: bool = False) -> int:
    spec = DATASETS[name]
    dest = data_root() / "benchmark" / spec["subdir"]
    dest.mkdir(parents=True, exist_ok=True)
    expected = _expected_hashes()
    rc = 0

    print(f"\n=== {name} -> {dest}")
    print(f"    licence: {spec['licence']}")
    for fname, url in spec["files"].items():
        target = dest / fname
        if target.exists() and not force:
            action = "present"
        elif verify_only:
            print(f"    {fname:<28} MISSING (verify-only, not downloading)")
            rc = max(rc, 2)
            continue
        else:
            print(f"    {fname:<28} downloading ...", flush=True)
            try:
                urllib.request.urlretrieve(url, target)  # noqa: S310
            except Exception as e:  # noqa: BLE001
                print(f"    {fname:<28} FAILED: {e}")
                rc = max(rc, 1)
                continue
            action = "downloaded"

        got = sha256_file(target)
        want = expected.get(fname)
        if want and got != want:
            print(f"    {fname:<28} {action}  {got[:16]}  "
                  f"HASH MISMATCH (expected {want[:16]})")
            print("      -> the mirror served different bytes than the locked "
                  "version. Investigate before using; do NOT silently re-lock.")
            rc = max(rc, 1)
        else:
            tag = "matches lock" if want else "no lock entry yet"
            print(f"    {fname:<28} {action}  {got[:16]}  ({tag})")
    return rc


def main() -> int:
    ap = argparse.ArgumentParser(description="Fetch SENTINEL evaluation datasets.")
    ap.add_argument("datasets", nargs="*", default=[], choices=[*DATASETS, []])
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--verify-only", action="store_true")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()

    names = list(DATASETS) if args.all or not args.datasets else args.datasets
    rc = 0
    for n in names:
        rc = max(rc, fetch(n, verify_only=args.verify_only, force=args.force))
    print()
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
