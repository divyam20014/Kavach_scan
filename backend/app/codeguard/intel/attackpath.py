"""Attack-path correlation.

A path is only built when there is an *evidenced connection*: an inventoried entry point (HTTP route) that
reaches the function containing an exploitable finding through the resolved call graph. Findings are added
to a path as supporting evidence only when they sit in a function ON that call chain, describe the same route
(missing authentication / authorization on the entry point), or are secrets stored in a file the chain executes.
Findings that merely share a repository, a file elsewhere or a severity are never merged.

Paths are leads for a reviewer, never proof of exploitability: confidence is `probable`, `potential` or
`needs_review`, never `confirmed`.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from app.codeguard.intel.graph import AppGraph, fid_node, route_node, vuln_node
from app.codeguard.intel.reach import FindingReach
from app.codeguard.intel.symbols import Symbols
from app.codeguard.model import Endpoint, EngineFinding
from app.codeguard.taint_python import VULN_CLASSES

EXPLOIT_CATEGORIES = frozenset({"injection", "deserialization", "xss", "file_security"})
WEAKNESS_CATEGORIES = frozenset({"cryptography", "information_disclosure", "configuration", "api_security"})
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
CONF_RANK = {"confirmed": 3, "probable": 2, "potential": 1, "needs_review": 0}
MAX_SUPPORT = 12
MAX_PATHS = 300

IMPACT_BY_CWE = {
    89: "read or modify database contents through the injectable value, including any sensitive tables the function touches",
    564: "read or modify database contents through the injectable value",
    78: "run operating-system commands as the application account",
    77: "run operating-system commands as the application account",
    94: "execute attacker-supplied code inside the application",
    95: "execute attacker-supplied code inside the application",
    22: "read or write files outside the intended directory",
    23: "read or write files outside the intended directory",
    918: "make the server issue requests to internal services or cloud metadata endpoints",
    502: "execute code or tamper with application state through a crafted serialized object",
    79: "run script in other users' browsers (session theft, actions on their behalf)",
    611: "read local files or reach internal hosts through XML external entities",
    601: "send users to an attacker-controlled site",
    90: "alter directory queries to bypass authentication or read entries",
    643: "alter XPath queries to read data they should not see",
    1336: "inject template code that runs on the server",
    98: "include attacker-chosen files or code",
    73: "control file names or paths used by the server",
}


@dataclass
class AttackPath:
    id: str
    title: str
    kind: str  # chain | direct | exposure
    entry: dict[str, Any]
    exposure: str
    reachability: str
    steps: list[dict[str, Any]]
    boundaries: list[dict[str, Any]]
    assets: list[dict[str, Any]]
    supporting: list[dict[str, Any]]
    impact: str
    risk: str
    risk_basis: str
    confidence: str
    confidence_basis: list[str]
    remediation: list[str]
    graph: dict[str, Any]
    also_reachable_from: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in (
            "id", "title", "kind", "entry", "exposure", "reachability", "steps", "boundaries", "assets", "supporting", "impact",
            "risk", "risk_basis", "confidence", "confidence_basis", "remediation", "graph", "also_reachable_from", "limitations")}


def role_of(f: EngineFinding) -> str:
    if f.engine in ("authentication", "authorization") and f.extra.get("route"):
        return "access_control"
    if f.engine == "sensitive_data":
        return "data_exposure"
    if f.engine in ("secrets", "git_history"):
        return "secret"
    if f.engine == "dependencies":
        return "dependency"
    if f.engine == "injection" or f.extra.get("vuln_class") or f.category in EXPLOIT_CATEGORIES:
        return "exploit"
    if f.category in WEAKNESS_CATEGORIES or f.engine in ("sast", "configuration", "authentication", "authorization", "api_security"):
        return "weakness"
    return "other"


def _brief(f: EngineFinding, role: str) -> dict[str, Any]:
    return {"fingerprint": f.fingerprint, "rule_id": f.rule_id, "title": f.title, "severity": f.severity, "confidence": f.confidence,
            "role": role, "path": f.path, "line": f.line, "engine": f.engine}


def _impact(f: EngineFinding) -> str:
    for c in f.cwe:
        if c in IMPACT_BY_CWE:
            return IMPACT_BY_CWE[c]
    return (f.impact or f.title)[:240]


def _boundaries(ep: Endpoint, assets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    authn = {"required": "enforced", "public": "none (route is public)", "none-detected": "none detected", "unknown": "unknown"}.get(ep.auth, ep.auth)
    out = [{"name": "Internet -> application: authentication", "state": authn, "evidence": ep.auth_evidence[:200]},
           {"name": "Caller -> record: authorization / ownership", "state": {"role-check": "role check present", "ownership-check": "ownership check present",
                                                                            "none-detected": "none detected"}.get(ep.authz, ep.authz), "evidence": ep.authz}]
    if any(a["type"] == "external_service" for a in assets):
        out.append({"name": "Application -> external service", "state": "outbound call on this path", "evidence": ""})
    if any(a["type"] in ("table", "database") for a in assets):
        out.append({"name": "Application -> data store", "state": "data access on this path", "evidence": ""})
    return out


def _assets(g: AppGraph, fids: list[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for fid in fids:
        for e in g.out(fid_node(fid), "reads", "writes", "uses"):
            n = g.nodes.get(e.dst)
            if n is None or n.id in seen:
                continue
            seen.add(n.id)
            rel = {"reads": "reads", "writes": "writes", "uses": "uses"}[e.type]
            out.append({"type": n.type, "name": n.label, "relation": rel, "strength": e.strength, "evidence": e.evidence,
                        "sensitivity": n.props.get("sensitivity", ""), "node": n.id})
    return out


def _confidence(base: str, fr: FindingReach, steps: list[dict[str, Any]], entry: Endpoint) -> tuple[str, list[str]]:
    basis: list[str] = []
    rank = {"probable": 2, "potential": 1, "needs_review": 0, "confirmed": 2}.get(base, 1)
    basis.append(f"underlying finding confidence: {base}")
    if fr.state != "confirmed_reachable":
        rank = min(rank, 1)
        basis.append("entry point reaches the code only through uncertain call edges")
    else:
        basis.append("entry point reaches the code through resolved calls")
    weak = [s for s in steps if s.get("via") and s["via"]["strength"] != "confirmed"]
    if weak:
        rank = min(rank, 1)
        basis.append(f"{len(weak)} call edge(s) are matched by name only")
    if entry.auth == "unknown":
        rank = min(rank, 1)
        basis.append("authentication state of the entry point is unknown")
    if fr.conditional_edges:
        basis.append(f"{fr.conditional_edges} call(s) on the path are conditional (may not execute for every request)")
    return {2: "probable", 1: "potential", 0: "needs_review"}[rank], basis


def _effective_severity(f: EngineFinding, fr: FindingReach) -> tuple[str, str]:
    """Severity used for the path's risk. The lexical engine caps `high` at `medium` because it matches patterns, not parsed
    code; on a confirmed route path where a request value reaches the sink, the class's own severity applies, so the path is
    rated like the same flaw found by the Python AST engine."""
    if f.extra.get("analysis") == "lexical" and fr.state == "confirmed_reachable" and fr.source_to_sink \
            and f.extra.get("source_kind", "http") == "http":
        base = str(VULN_CLASSES.get(str(f.extra.get("vuln_class")), {}).get("severity", f.severity))
        if SEV_RANK.get(base, 0) > SEV_RANK.get(f.severity, 0):
            return base, (f"underlying finding severity is {f.severity} (pattern-matched code); {base} is the class severity, "
                          "used because a request value reaches the sink on a confirmed route path")
    return f.severity, f"underlying finding severity is {f.severity}"


def _risk(exploit: EngineFinding, exposure: str, assets: list[dict[str, Any]], supporting: list[dict[str, Any]],
          severity: tuple[str, str] | None = None) -> tuple[str, str]:
    eff, first = severity or (exploit.severity, f"underlying finding severity is {exploit.severity}")
    sev = SEV_RANK.get(eff, 1)
    why = [first]
    sensitive = any(a["type"] == "sensitive_data" or (a["type"] == "table" and a["relation"] in ("reads", "writes")) for a in assets)
    if exposure == "unauthenticated" and sev >= 3:
        why.append("the entry point shows no authentication")
        if sensitive:
            why.append("the chain touches stored or sensitive data")
            return "critical", "; ".join(why)
        if any(s["role"] == "access_control" for s in supporting) and eff == "high":
            return "critical", "; ".join(why + ["missing access control is reported on the same route"])
        return "high", "; ".join(why)
    if exposure == "authenticated" and sev >= 3:
        why.append("an authenticated session is required")
        return ("high" if sensitive else eff), "; ".join(why)
    return eff, "; ".join(why)


def _remediation(exploit: EngineFinding, ep: Endpoint, supporting: list[dict[str, Any]], fr: FindingReach) -> list[str]:
    out: list[str] = []
    if exploit.remediation:
        out.append(f"At the sink ({exploit.path}:{exploit.line}): {exploit.remediation}")
    if ep.auth in ("none-detected", "public") and fr.exposure == "unauthenticated":
        out.append(f"Require authentication on {ep.method} {ep.path}, or confirm it is intentionally public.")
    if ep.authz == "none-detected":
        out.append(f"Add an ownership or role check in {ep.handler} before the data access.")
    for s in supporting:
        if s["role"] in ("data_exposure", "weakness", "secret") and s["fingerprint"] != exploit.fingerprint:
            out.append(f"{s['title']} ({s['path']}:{s['line']}): see finding {s['rule_id']}.")
    return list(dict.fromkeys(out))[:8]


def build_paths(findings: list[EngineFinding], reach: dict[str, FindingReach], sym: Symbols, g: AppGraph,
                endpoints: list[Endpoint], dynamic_files: set[str]) -> list[AttackPath]:
    by_func: dict[str, list[EngineFinding]] = {}
    by_route: dict[tuple[str, str], list[EngineFinding]] = {}
    for f in findings:
        fn = sym.enclosing(f.path, f.line) if f.line else None
        if fn is not None:
            by_func.setdefault(fn.fid, []).append(f)
        if role_of(f) == "access_control":
            by_route.setdefault((f.extra.get("method", ""), f.extra.get("route", "")), []).append(f)
    ep_by_key = {(e.method, e.path, e.file): e for e in endpoints}
    paths: list[AttackPath] = []
    for f in findings:
        role = role_of(f)
        fr = reach.get(f.fingerprint)
        if role not in ("exploit", "data_exposure") or fr is None or fr.entry is None:
            continue
        if role == "data_exposure" and f.extra.get("sink_kind") != "response":
            continue  # logging / storage leaks reach log readers, not the route's caller: not an entry-point attack path
        if fr.state not in ("confirmed_reachable", "potentially_reachable"):
            continue
        ep = ep_by_key.get((fr.entry["method"], fr.entry["path"], fr.entry["file"]))
        if ep is None:
            continue
        fids = [s["fid"] for s in fr.path if s.get("fid") in sym.funcs]
        # supporting findings: on the call chain, on the same route, or secrets in executed files
        support: dict[str, dict[str, Any]] = {f.fingerprint: _brief(f, role)}
        for fid in fids:
            for other in by_func.get(fid, []):
                orole = role_of(other)
                if other.fingerprint not in support and orole in ("exploit", "data_exposure", "weakness", "access_control"):
                    support[other.fingerprint] = _brief(other, orole)
        for other in by_route.get((ep.method, ep.path), []):
            support.setdefault(other.fingerprint, _brief(other, "access_control"))
        path_files = {sym.funcs[fid].path for fid in fids}
        for other in findings:
            if role_of(other) == "secret" and other.path in path_files and other.fingerprint not in support:
                support[other.fingerprint] = _brief(other, "secret")
        supporting = sorted(support.values(), key=lambda s: (-SEV_RANK.get(s["severity"], 0), s["path"], s["line"]))[:MAX_SUPPORT]
        assets = _assets(g, fids)
        if role == "data_exposure":
            sens = [a for a in assets if a["type"] == "sensitive_data"]
            if not any(s["role"] == "access_control" for s in supporting) and fr.exposure != "unauthenticated":
                continue  # exposure behind authentication with no access-control finding is not an attack path
            if not sens:
                assets.append({"type": "sensitive_data", "name": f.extra.get("data_class", "sensitive data"), "relation": "exposes", "strength": "confirmed",
                               "evidence": f"{f.path}:{f.line}", "sensitivity": f.extra.get("sensitivity", ""), "node": ""})
        roles = {s["role"] for s in supporting}
        kind = "exposure" if role == "data_exposure" else ("chain" if len(roles - {"exploit"}) > 0 else "direct")
        steps: list[dict[str, Any]] = [{"kind": "entry", "label": f"{ep.method} {ep.path}", "file": ep.file, "line": ep.line,
                                        "detail": f"auth: {ep.auth}; authz: {ep.authz}", "via": None}]
        for s in fr.path:
            steps.append({"kind": "call", "label": s["function"], "file": s["file"], "line": s["line"], "detail": "", "via": s["via"]})
        steps.append({"kind": "sink", "label": f.title[:100], "file": f.path, "line": f.line, "detail": f"{f.rule_id} ({f.severity}, {f.confidence})", "via": None})
        for a in assets[:6]:
            steps.append({"kind": "asset", "label": f"{a['relation']} {a['type'].replace('_', ' ')} {a['name']}", "file": "", "line": 0,
                          "detail": a["evidence"], "via": None})
        conf, basis = _confidence(f.confidence, fr, steps, ep)
        if set(fr.path[i]["file"] for i in range(len(fr.path))) & dynamic_files:
            basis.append("a file on the path uses dynamic dispatch; real call targets may differ")
        risk, risk_basis = _risk(f, fr.exposure, assets, supporting, _effective_severity(f, fr))
        pid = "AP-" + hashlib.sha256(f"{ep.method}|{ep.path}|{ep.file}|{f.fingerprint}".encode()).hexdigest()[:10]
        impact = _impact(f)
        if fr.exposure == "unauthenticated":
            impact += "; the entry point shows no authentication, so this may be possible without logging in"
        sens_assets = [a["name"] for a in assets if a["type"] in ("table", "sensitive_data")]
        if sens_assets:
            impact += f". Data in scope: {', '.join(dict.fromkeys(sens_assets))[:160]}"
        gnodes = [route_node(ep), *[fid_node(x) for x in fids], vuln_node(f), *[a["node"] for a in assets if a["node"]]]
        gnodes = [n for n in dict.fromkeys(gnodes) if n in g.nodes]
        gedges = [{"source": e.src, "target": e.dst, "type": e.type, "strength": e.strength}
                  for e in g.edges.values() if e.src in gnodes and e.dst in gnodes and e.type in ("calls", "reads", "writes", "uses", "contains_vulnerability")]
        graph = {"nodes": [{"id": n, "type": g.nodes[n].type, "label": g.nodes[n].label} for n in gnodes], "edges": gedges}
        paths.append(AttackPath(
            id=pid, title=f"{ep.method} {ep.path} -> {f.title[:80]}", kind=kind, entry=fr.entry, exposure=fr.exposure, reachability=fr.state,
            steps=steps, boundaries=_boundaries(ep, assets), assets=assets, supporting=supporting, impact=impact, risk=risk, risk_basis=risk_basis,
            confidence=conf, confidence_basis=basis, remediation=_remediation(f, ep, supporting, fr), graph=graph,
            also_reachable_from=[] if fr.other_entries == 0 else [f"{fr.other_entries} other route(s) also reach this code"],
            limitations=["Static path from inventoried routes by name-resolved calls; not exercised at runtime.",
                         "A path is a lead for review. Gateways, middleware or policies outside the repository are not visible."]))
    paths.sort(key=lambda p: (-SEV_RANK.get(p.risk, 0), -CONF_RANK.get(p.confidence, 0), p.kind != "chain", p.id))
    return paths[:MAX_PATHS]
