#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 17 — production-risk audit.

A freeze is only worth having if it is CHECKED against the code rather than
asserted about it. This module inspects the shipped `services/` tree for the
specific risks §F names, and reports what it finds — including when what it
finds contradicts the recommended configuration.

It changes nothing. Phase 17 is a freeze, not a refactor: silently rewiring
production to match a document would destroy the very property the freeze is
supposed to establish.
"""

from __future__ import annotations

import ast
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[3]
SERVICES = _REPO_ROOT / "services"

#: Components the evidence REJECTED. Reachability from services/ is a finding.
REJECTED_SYMBOLS = {
    "run_fusion": "anomaly-lift fusion (REJECTED, Phases 5-7)",
    "fused_score": "anomaly-lift fused score (REJECTED, Phase 5)",
    "lift": "anomaly-lift ratio (REJECTED, Phase 5)",
}
RESEARCH_IMPORTS = ("torch", "sklearn.neural_network", "transformers")


def _py_files(root: Path):
    return sorted(p for p in root.rglob("*.py") if "__pycache__" not in str(p))


def scan_research_imports() -> dict:
    """Does any production module import a research-only dependency?"""
    hits = {}
    for p in _py_files(SERVICES):
        try:
            tree = ast.parse(p.read_text())
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            mods = []
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                mods = [node.module or ""]
            for m in mods:
                for bad in RESEARCH_IMPORTS:
                    if m == bad or m.startswith(bad + "."):
                        hits.setdefault(str(p.relative_to(_REPO_ROOT)), []).append(m)
    return {"clean": not hits, "hits": hits,
            "checked": [str(p.relative_to(_REPO_ROOT)) for p in _py_files(SERVICES)]}


def scan_rejected_components() -> dict:
    """Is a REJECTED component reachable from the shipped pipeline?"""
    found = {}
    for p in _py_files(SERVICES):
        text = p.read_text()
        rel = str(p.relative_to(_REPO_ROOT))
        for sym, why in REJECTED_SYMBOLS.items():
            lines = [i + 1 for i, ln in enumerate(text.splitlines())
                     if sym in ln and not ln.strip().startswith("#")]
            if lines:
                found.setdefault(sym, {"why": why, "locations": {}})
                found[sym]["locations"][rel] = lines[:6]
    return {"clean": not found, "found": found}


def selection_path() -> dict:
    """WHICH score does the shipped assembler select events on?

    This is the question the whole freeze turns on: the research arms of Phases
    8-16 selected with the raw UEBA score, so if production selects on something
    else, the validated configuration is not the shipped one.
    """
    import ast

    inc = SERVICES / "graph" / "incidents.py"
    text = inc.read_text()
    tree = ast.parse(text)

    # Absence of fused_score is necessary but NOT sufficient — a selector could
    # be absent, broken, or silently falling back. Verify the raw path POSITIVELY.
    fn = {n.name: n for n in ast.walk(tree)
          if isinstance(n, ast.FunctionDef)}

    sel = fn.get("select_candidates")
    sel_src = ast.get_source_segment(text, sel) if sel else ""
    asm = fn.get("assemble")
    asm_src = ast.get_source_segment(text, asm) if asm else ""

    selects_raw = bool(sel) and "anomaly_score" in sel_src \
        and "ueba_percentile" in sel_src
    # A fallback is the specific danger: it would reinstate anomaly-lift exactly
    # when nobody is looking.
    has_fallback = "fused_score" in sel_src and "raise" not in sel_src
    fails_closed = bool(sel) and "CandidateSelectionUnavailable" in sel_src
    assembly_reads_fused = "fused_score" in asm_src

    return {
        "file": str(inc.relative_to(_REPO_ROOT)),
        "selects_on_fused_score": assembly_reads_fused,
        "requires_fused_score_column": '"fused_score"' in text
                                       and "REFUTED" not in text,
        "raw_ueba_selector_present": selects_raw,
        "selector_fails_closed": fails_closed,
        "silent_fusion_fallback": has_fallback,
        "research_validated_selector": "F_ueba_only (raw UEBA percentile rank)",
        "validated_in": "Phases 8, 9, 10, 13, 14, 15, 16",
        "matches_validated_configuration": (
            selects_raw and fails_closed
            and not assembly_reads_fused and not has_fallback),
    }


def scan_env_flags() -> dict:
    """Environment flags that can change production behaviour at run time."""
    flags = {}
    for p in _py_files(SERVICES):
        text = p.read_text()
        for i, ln in enumerate(text.splitlines(), 1):
            if "os.getenv(" in ln or "environ" in ln:
                flags.setdefault(str(p.relative_to(_REPO_ROOT)), []).append(
                    (i, ln.strip()[:96]))
    return {"flags": flags, "count": sum(len(v) for v in flags.values())}


def scan_unbounded_storage() -> dict:
    """Is the evidence layer bounded where production would use it?"""
    from packages.research.evidence import layer as EV

    return {"m2_max_records": EV.MAX_RECORDS, "m2_max_age_days": EV.MAX_AGE_DAYS,
            "m2_bounded": EV.MAX_RECORDS > 0 and EV.MAX_AGE_DAYS > 0,
            "m1_bounded": False,
            "m1_note": ("M1 emits one record per dropped component and has no "
                        "intrinsic bound; this is why M2 is the production choice")}


def torch_dependency() -> dict:
    """Is torch a production dependency, or an optional research extra?"""
    py = (_REPO_ROOT / "pyproject.toml").read_text()
    in_core = False
    section = None
    for ln in py.splitlines():
        s = ln.strip()
        if s.startswith("["):
            section = s
        if "torch" in s and not s.startswith("#"):
            if section and "optional" not in section.lower():
                in_core = True
    return {"declared_optional": not in_core,
            "imported_by_services": bool(scan_research_imports()["hits"]),
            "status": "RESEARCH_ONLY" if not in_core else "PRODUCTION_DEPENDENCY"}


SEVERITY = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")


def audit() -> dict:
    """The full production-risk audit, with findings and a release verdict."""
    imports = scan_research_imports()
    rejected = scan_rejected_components()
    sel = selection_path()
    flags = scan_env_flags()
    storage = scan_unbounded_storage()
    torch = torch_dependency()

    findings = []
    if not sel["matches_validated_configuration"]:
        findings.append({
            "id": "REL-01", "severity": "HIGH",
            "title": ("shipped pipeline selects events on anomaly-lift "
                      "fused_score, a REJECTED component"),
            "detail": (
                "services/graph/incidents.py requires a fused_score column and "
                "thresholds it at TAU. fused_score is produced by "
                "services/graph/fuse.py run_fusion(), which computes the "
                "anomaly-lift ratio. Phases 5-7 refuted anomaly-lift and fusion; "
                "Phases 8-16 validated assembly using the RAW UEBA score "
                "(F_ueba_only). The validated configuration is therefore NOT the "
                "shipped configuration."),
            "impact": ("production event selection uses a mechanism the project's "
                       "own evidence found harmful, and no assembly result in "
                       "Phases 8-16 was measured on the shipped selector"),
            "disposition": "RELEASE_BLOCKER",
            "corrective_action": (
                "make raw-UEBA percentile selection the production path in "
                "services/graph/incidents.py, as a DECLARED change with its own "
                "regression against the Phase 8-16 results — not a silent edit "
                "during a freeze"),
        })
    if not imports["clean"]:
        findings.append({
            "id": "REL-02", "severity": "HIGH",
            "title": "a research-only dependency is imported by services/",
            "detail": str(imports["hits"]), "impact": "research leaks into production",
            "disposition": "RELEASE_BLOCKER",
            "corrective_action": "remove the import or move the module to packages/research/",
        })
    if not storage["m2_bounded"]:
        findings.append({
            "id": "REL-03", "severity": "HIGH",
            "title": "evidence storage is unbounded",
            "detail": str(storage), "impact": "resource-exhaustion primitive",
            "disposition": "RELEASE_BLOCKER",
            "corrective_action": "set M2 bounds before release",
        })

    blockers = [f for f in findings if f["disposition"] == "RELEASE_BLOCKER"]
    return {
        "research_imports": imports,
        "rejected_components": rejected,
        "selection_path": sel,
        "env_flags": flags,
        "storage": storage,
        "torch": torch,
        "findings": findings,
        "n_blockers": len(blockers),
        "release_status": ("RELEASE_BLOCKED" if blockers else "RELEASE_CANDIDATE"),
    }
