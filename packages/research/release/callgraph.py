#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 18 — production call graph and fusion reachability.

Module-level reachability is NOT sufficient here, and assuming it would produce
a false clean bill of health: `services/graph/incidents.py` legitimately imports
`services/graph/fuse.py` for graph construction (`build_similarity_graph`,
`compute_idf`, `graph_entities`, `load_event_data`). Fusion lives in the same
module as those helpers, so "incidents imports fuse" is true both before and
after Phase 18 and says nothing about whether fusion RUNS.

So this builds a SYMBOL-level call graph: function -> functions it calls, with
imported names resolved to their defining module. Reachability is then asked of
the thing that actually matters — can the production incident entry point reach
`run_fusion`, and can anything on that path read `fused_score`?

Static analysis, with its limits stated: it does not resolve dynamic dispatch,
`getattr` calls, or callables passed as values. Those limits are reported in the
output rather than glossed over, and the accompanying tests check behaviour at
run time as well.
"""

from __future__ import annotations

import ast
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[3]

#: Where production execution begins.
PRODUCTION_ENTRYPOINTS = {
    "services.graph.incidents:main": "incident assembly CLI",
    "services.graph.incidents:assemble": "assembly entry used by services",
}

#: The refuted machinery. Reaching any of these from production is REL-01.
FUSION_SYMBOLS = {"services.graph.fuse:run_fusion"}

#: Modules that are evaluation harnesses, not the production request path.
#: They MAY call fusion: that is what they measure, and their numbers are the
#: historical baseline claims. They are excluded from the production graph and
#: listed explicitly so the exclusion is auditable rather than silent.
EVALUATION_MODULES = {
    "services.graph.ot_eval": "OT detection evaluator (baseline ot_detection)",
    "services.graph.scenario2_eval": "scenario-2 evaluator (baseline fusion_scenario2)",
    "services.graph.evaluate_incidents": "incident evaluation report",
    "services.soar.evaluate": "SOAR coverage evaluator",
}


def _module_name(p: Path) -> str:
    return ".".join(p.relative_to(_REPO_ROOT).with_suffix("").parts)


def _py_files(root: Path):
    return sorted(x for x in root.rglob("*.py") if "__pycache__" not in str(x))


class _ModuleIndex:
    """Functions defined per module, plus how imported names resolve."""

    def __init__(self, roots: list[Path]):
        self.defs: dict[str, ast.AST] = {}      # "mod:func" -> node
        self.aliases: dict[str, dict[str, str]] = {}  # mod -> {local: "mod:sym"}
        self.modules: dict[str, ast.Module] = {}
        for root in roots:
            for p in _py_files(root):
                try:
                    tree = ast.parse(p.read_text())
                except SyntaxError:
                    continue
                mod = _module_name(p)
                self.modules[mod] = tree
                self.aliases[mod] = {}
                for node in ast.walk(tree):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self.defs[f"{mod}:{node.name}"] = node
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        for a in node.names:
                            local = a.asname or a.name
                            self.aliases[mod][local] = f"{node.module}:{a.name}"
                    elif isinstance(node, ast.Import):
                        for a in node.names:
                            local = a.asname or a.name
                            self.aliases[mod][local] = f"{a.name}:*"

    def resolve(self, mod: str, name: str) -> str | None:
        """Resolve a called name to 'module:symbol' if we can."""
        al = self.aliases.get(mod, {})
        if name in al:
            return al[name]
        if f"{mod}:{name}" in self.defs:
            return f"{mod}:{name}"
        return None


def _called_names(node: ast.AST) -> list[tuple[str, str | None]]:
    """(bare_name, attr_base) for every call in a function body."""
    out = []
    for n in ast.walk(node):
        if not isinstance(n, ast.Call):
            continue
        f = n.func
        if isinstance(f, ast.Name):
            out.append((f.id, None))
        elif isinstance(f, ast.Attribute):
            base = f.value.id if isinstance(f.value, ast.Name) else None
            out.append((f.attr, base))
    return out


def build_graph() -> dict:
    idx = _ModuleIndex([_REPO_ROOT / "services", _REPO_ROOT / "packages"])
    edges: dict[str, set[str]] = {}
    for key, node in idx.defs.items():
        mod = key.split(":")[0]
        tgt: set[str] = set()
        for name, base in _called_names(node):
            r = idx.resolve(mod, name)
            if r is None and base:
                # e.g. `inc_mod.assemble(...)` — resolve through the module alias
                b = idx.aliases.get(mod, {}).get(base)
                if b:
                    bmod = b.split(":")[0]
                    if f"{bmod}:{name}" in idx.defs:
                        r = f"{bmod}:{name}"
            if r and r in idx.defs:
                tgt.add(r)
        edges[key] = tgt
    return {"edges": edges, "index": idx}


def reachable_from(entry: str, edges: dict[str, set[str]],
                   blocked: set[str] | None = None) -> set[str]:
    """Symbols reachable from `entry`, not descending into `blocked` modules."""
    blocked = blocked or set()
    seen, stack = set(), [entry]
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        for nxt in edges.get(cur, ()):
            if nxt.split(":")[0] in blocked:
                continue
            stack.append(nxt)
    return seen


def _path_to(entry: str, target: str, edges: dict[str, set[str]],
             blocked: set[str]) -> list[str] | None:
    """A concrete call path, so a violation is shown rather than asserted."""
    from collections import deque

    q, prev = deque([entry]), {entry: None}
    while q:
        cur = q.popleft()
        if cur == target:
            path, n = [], cur
            while n is not None:
                path.append(n)
                n = prev[n]
            return list(reversed(path))
        for nxt in edges.get(cur, ()):
            if nxt.split(":")[0] in blocked or nxt in prev:
                continue
            prev[nxt] = cur
            q.append(nxt)
    return None


def fusion_reachability() -> dict:
    """Can production reach fusion? Reported per entry point, with paths."""
    g = build_graph()
    edges = g["edges"]
    blocked = set(EVALUATION_MODULES)

    results = {}
    for entry, desc in PRODUCTION_ENTRYPOINTS.items():
        reach = reachable_from(entry, edges, blocked=blocked)
        hits = {}
        for sym in FUSION_SYMBOLS:
            if sym in reach:
                hits[sym] = _path_to(entry, sym, edges, blocked)
        results[entry] = {
            "description": desc,
            "n_reachable": len(reach),
            "fusion_reachable": bool(hits),
            "paths": hits,
            "reaches_selector": "services.graph.incidents:select_candidates" in reach,
        }

    clean = not any(r["fusion_reachable"] for r in results.values())
    return {
        "entrypoints": results,
        "fusion_unreachable_from_production": clean,
        "evaluation_modules_excluded": EVALUATION_MODULES,
        "analysis_limits": [
            "static: does not resolve dynamic dispatch or getattr-style calls",
            "callables passed as values are not followed",
            "runtime behaviour is checked separately by the Phase 18 tests",
        ],
    }


#: Modules whose fused_score mentions are presentation pass-through: they render
#: or forward the value when it exists and tolerate its absence. They never
#: select events and never assemble incidents.
PRESENTATION_MODULES = {
    "services.api.main": "BFF response fields; reads with `or 0` when absent",
    "services.attribution.agent": ("evidence ORDERING for the agent prompt; "
                                   "falls through to anomaly_score when absent"),
    "services.soar.evaluate": "coverage report field",
}

#: Where fusion is DEFINED. Not production, not presentation.
FUSION_SOURCE = {"services.graph.fuse": "run_fusion() and the fused_score column"}


def _executable_lines(text: str) -> list[int]:
    """Line numbers mentioning fused_score in CODE — not comments or docstrings.

    Classifying a docstring as a production dependency would overstate the
    coupling; ignoring real code would understate it. So strip both comments and
    string literals via the AST before looking.
    """
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    doc_spans: set[int] = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            doc_spans.update(range(n.lineno, (n.end_lineno or n.lineno) + 1))
    return [i + 1 for i, ln in enumerate(text.splitlines())
            if "fused_score" in ln
            and not ln.strip().startswith("#")
            and (i + 1) not in doc_spans]


def fused_score_readers() -> dict:
    """Which production modules still mention fused_score, and in what role.

    A mention is not a dependency. This separates executable references from
    documentation, and classifies each module explicitly rather than guessing,
    so `PRODUCTION_PATH` means what it says.
    """
    out = {}
    for p in _py_files(_REPO_ROOT / "services"):
        text = p.read_text()
        rel = str(p.relative_to(_REPO_ROOT))
        mod = _module_name(p)
        all_lines = [i + 1 for i, ln in enumerate(text.splitlines())
                     if "fused_score" in ln]
        code_lines = _executable_lines(text)
        if not all_lines:
            continue
        if mod in EVALUATION_MODULES:
            role, why = "EVALUATION", EVALUATION_MODULES[mod]
        elif mod in FUSION_SOURCE:
            role, why = "FUSION_SOURCE", FUSION_SOURCE[mod]
        elif mod in PRESENTATION_MODULES:
            role, why = "PRESENTATION", PRESENTATION_MODULES[mod]
        elif not code_lines:
            role, why = "DOCUMENTATION_ONLY", "mentioned only in docstrings/comments"
        else:
            role, why = "PRODUCTION_PATH", "executable reference on the shipped path"
        out[rel] = {"lines": all_lines, "executable_lines": code_lines,
                    "role": role, "note": why}
    return out


def audit_callgraph() -> dict:
    r = fusion_reachability()
    return {**r, "fused_score_mentions": fused_score_readers()}
