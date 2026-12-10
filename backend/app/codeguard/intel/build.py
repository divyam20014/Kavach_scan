"""Orchestrates the intelligence layer for one scan: symbols -> call graph -> reachability -> graph -> attack paths."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from app.codeguard import taint_lexical as tl
from app.codeguard.intel import attackpath, graph, reach, symbols
from app.codeguard.intel.dataflow import Flow
from app.codeguard.model import Endpoint, EngineFinding, SourceFile

INTEL_VERSION = "1"
SUPPORTED_LANGUAGES = frozenset({"python", *tl.SPECS})

LIMITATIONS = [
    "The call graph is built from names, not types: a call through an object (obj.method()) is a 'potential' edge, a bare call to a name defined once "
    "(or self/this, or a resolved import) is 'confirmed'. Interfaces, overrides, callbacks, closures stored in variables and generics are not resolved.",
    "Entry points are the HTTP routes the API inventory found. Message consumers, scheduled jobs, CLI commands, gRPC and framework lifecycle hooks are not entry points, "
    "so code only reachable from them is reported as potentially reachable (when called from other code) or unknown, never as unreachable.",
    "'Unreachable' means unreachable within the analysed scope and is only reported when no route, start-up code, reference or dynamic-dispatch marker "
    "(reflection, eval, DI, plugins, decorators, string lookups) could reach the function; otherwise the result is 'unknown'.",
    "Conditional execution is modelled only for Python (`if False:` branches are dropped) and conditional calls are flagged, not pruned. Path conditions are not solved.",
    "Database tables, models and external services are inferred from SQL text, ORM call shapes and URL literals/SDK names in function bodies; a computed URL is "
    "recorded as a '(computed URL)' service with 'potential' strength.",
    "An attack path connects a route to a finding through the call graph. It does not prove exploitability, ignores controls outside the repository "
    "(gateway, WAF, network policy) and is never reported with 'confirmed' confidence.",
]


@dataclass
class Intel:
    graph: graph.AppGraph
    reach: list[reach.FindingReach]
    paths: list[attackpath.AttackPath]
    summary: dict[str, Any]
    warnings: list[str] = field(default_factory=list)


def build(repo_name: str, files: list[SourceFile], endpoints: list[Endpoint], findings: list[EngineFinding], flows: list[Flow],
          checkpoint: Callable[[], None] = lambda: None, dependencies: list[dict[str, str]] | None = None) -> Intel:
    code_files = [f for f in files if f.language in SUPPORTED_LANGUAGES]
    sym = symbols.build_symbols(code_files, checkpoint)
    roots, unresolved = reach.route_roots(sym, endpoints)
    anon: dict[str, list[tuple[str, int]]] = {}
    for ep in unresolved:
        lang = next((f.language for f in code_files if f.path == ep.file), "")
        if lang and lang != "python":
            anon.setdefault(ep.file, []).append((f"<route {ep.method} {ep.path}>", ep.line))
    if anon:
        sym = symbols.build_symbols(code_files, checkpoint, anon)
        roots, unresolved = reach.route_roots(sym, endpoints)
    checkpoint()
    res = reach.resolve_calls(sym)
    reaches = reach.reach_from_roots(roots, res)
    checkpoint()
    classified = reach.classify(findings, sym, res, reaches, roots, endpoints, files, SUPPORTED_LANGUAGES)
    reach_by_fp = {r.fingerprint: r for r in classified}
    g = graph.build_graph(repo_name, files, sym, res, roots, endpoints, findings, flows, dependencies)
    checkpoint()
    dyn = {p for p, ms in sym.dynamic.items() if ms}
    paths = attackpath.build_paths(findings, reach_by_fp, sym, g, endpoints, dyn)
    states = dict.fromkeys(reach.STATES, 0)
    for r in classified:
        states[r.state] += 1
    exposure = {"unauthenticated": 0, "authenticated": 0, "unknown": 0}
    for r in classified:
        if r.state in ("confirmed_reachable", "potentially_reachable") and r.entry:
            exposure[r.exposure] += 1
    confirmed_edges = sum(1 for e in res.edges if e.strength == "confirmed")
    warnings: list[str] = []
    if not endpoints:
        warnings.append("no HTTP routes were inventoried: every code finding is 'unknown' for reachability and no attack paths can be built")
    elif unresolved:
        warnings.append(f"{len(unresolved)} of {len(endpoints)} routes could not be joined to a handler function and are not entry points in the call graph")
    if sym.parse_errors:
        warnings.append(f"{len(sym.parse_errors)} Python file(s) could not be parsed for the call graph")
    if g.truncated:
        warnings.append("the security graph hit its node/edge cap and is truncated")
    by_kind: dict[str, int] = {}
    by_risk: dict[str, int] = {}
    by_conf: dict[str, int] = {}
    for p in paths:
        by_kind[p.kind] = by_kind.get(p.kind, 0) + 1
        by_risk[p.risk] = by_risk.get(p.risk, 0) + 1
        by_conf[p.confidence] = by_conf.get(p.confidence, 0) + 1
    summary = {
        "intel_version": INTEL_VERSION,
        "call_graph": {"functions": len(sym.funcs), "edges": len(res.edges), "confirmed_edges": confirmed_edges,
                       "potential_edges": len(res.edges) - confirmed_edges, "unresolved_calls": res.unresolved_calls,
                       "too_ambiguous_calls_skipped": res.too_ambiguous, "files_with_dynamic_dispatch": len(dyn),
                       "entry_points": len(roots), "routes_without_handler": len(unresolved)},
        "reachability": {"by_state": states, "exposure_of_reachable_findings": exposure, "findings_classified": len(classified)},
        "attack_paths": {"total": len(paths), "by_kind": by_kind, "by_risk": by_risk, "by_confidence": by_conf},
        "graph": g.counts(), "warnings": warnings, "limitations": LIMITATIONS,
    }
    return Intel(g, classified, paths, summary, warnings)
