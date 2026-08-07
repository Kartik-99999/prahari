#!/usr/bin/env python3
"""PRAHARÍ SENTINEL — provenance capture for experiment manifests.

A number without provenance is not a result. Every manifest records the exact
code, data and environment that produced it, so any later phase can prove it is
comparing like with like:

  * git revision + dirty flag + branch + tag
  * SHA-256 of every input data artifact (content-addressed, not mtime)
  * versions of the libraries that decide numerical outcomes
  * the environment flags that change PRAHARÍ's behaviour (feature flags!)
  * seeds

The feature-flag capture matters most: PRAHARI_ENSEMBLE3 / SEQ / PEER /
INSIDER_FUSION / OFFLINE all change results, so a manifest that does not record
them cannot be compared against another.
"""

from __future__ import annotations

import hashlib
import os
import platform
import subprocess
import sys
from pathlib import Path

# Env vars that materially change detection / fusion / attribution behaviour.
PRAHARI_FLAGS = [
    "PRAHARI_ENSEMBLE3",
    "PRAHARI_SEQ_FEATURES",
    "PRAHARI_PEER_FEATURES",
    "PRAHARI_INSIDER_FUSION",
    "PRAHARI_OT_FEATURES",
    "PRAHARI_OFFLINE",
    "PRAHARI_SCENARIO_YAML",
    "PRAHARI_GNN_FUSION",
]

_VERSIONED = [
    "numpy",
    "pandas",
    "scipy",
    "sklearn",
    "networkx",
    "pyod",
    "torch",
]


def _git(repo: Path, *args: str) -> str:
    try:
        return subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except Exception:
        return ""


def git_provenance(repo: Path) -> dict:
    """Revision + working-tree state.

    `dirty` counts MODIFICATIONS TO TRACKED FILES only — those change the code
    that produced the result. Untracked files (a freshly-written result manifest,
    scratch notebooks) do not, so they are counted separately rather than
    marking every first run dirty.
    """
    tracked = _git(repo, "status", "--porcelain", "--untracked-files=no")
    untracked = _git(repo, "ls-files", "--others", "--exclude-standard")
    return {
        "revision": _git(repo, "rev-parse", "HEAD"),
        "revision_short": _git(repo, "rev-parse", "--short", "HEAD"),
        "branch": _git(repo, "rev-parse", "--abbrev-ref", "HEAD"),
        "describe": _git(repo, "describe", "--tags", "--always", "--dirty"),
        "dirty": bool(tracked),
        "dirty_files": [ln[3:] for ln in tracked.splitlines()][:50],
        "untracked_count": len([x for x in untracked.splitlines() if x]),
    }


def sha256_file(path: Path, *, chunk: int = 1 << 20) -> str | None:
    if not path.exists() or path.is_dir():
        return None
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def data_provenance(paths: dict[str, Path]) -> dict:
    """Content hashes + sizes for every declared input artifact."""
    out = {}
    for name, p in paths.items():
        p = Path(p)
        out[name] = {
            "path": str(p),
            "exists": p.exists(),
            "sha256": sha256_file(p),
            "bytes": p.stat().st_size if p.exists() and not p.is_dir() else None,
        }
    return out


def library_versions() -> dict:
    import importlib

    out = {}
    for m in _VERSIONED:
        try:
            out[m] = getattr(importlib.import_module(m), "__version__", "unknown")
        except Exception:
            out[m] = None
    return out


def flag_state() -> dict:
    """The PRAHARÍ feature flags in force. Absent flag => None (i.e. default)."""
    return {k: os.getenv(k) for k in PRAHARI_FLAGS}


def environment() -> dict:
    return {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "machine": platform.machine(),
        "libraries": library_versions(),
        "prahari_flags": flag_state(),
    }


def capture(repo: Path, data_paths: dict[str, Path], seeds: dict | None = None) -> dict:
    return {
        "git": git_provenance(repo),
        "environment": environment(),
        "data": data_provenance(data_paths),
        "seeds": seeds or {},
    }
