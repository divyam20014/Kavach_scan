"""API contract engine: OpenAPI 3.0/3.1 and Swagger 2.0 documents in the repository.

Two kinds of finding:
  * contract-only (CG-OAS-0xx): what the document itself says (unauthenticated operations, weak schemes, cleartext
    servers, missing pagination, privileged request properties, sensitive response properties);
  * drift (CG-OAS-1xx): the document compared with the routes the API inventory found in source code.

Nothing is sent to a running service. A document that matches none of the inventoried routes is assumed to describe
some other service and is excluded from drift analysis (and listed), rather than reporting every route as missing.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from app.codeguard.api_security import MUTATING, PUBLIC_PATH, SENSITIVE_PATH
from app.codeguard.contract import reader
from app.codeguard.contract.reader import Op, Spec
from app.codeguard.contract.rules import ALL_IDS, RULES
from app.codeguard.iac.common import Emitter, Unit
from app.codeguard.model import Endpoint, EngineFinding, SourceFile

__all__ = ["ALL_IDS", "RULES", "ContractResult", "analyze"]

MAX_SPECS = 50
_SPEC_EXT = (".json", ".yaml", ".yml")
_PAGING = re.compile(r"(?i)^\$?(limit|page|per_?page|page_?size|page_?number|size|offset|cursor|skip|take|top|count|max|next_?token|starting_after|after|before)$")
_PRIVILEGED = re.compile(r"(?i)^(role|roles|is_?admin|admin|is_?staff|is_?superuser|is_?super_?admin|permissions?|scopes?|owner_?id|tenant_?id|"
                         r"org(anization)?_?id|account_?type|balance|credit|verified|is_?verified|privileges?|group_?ids?)$")
_SENSITIVE = re.compile(r"(?i)^(password|passwd|pwd|password_?hash|hashed_?password|secret|client_?secret|api_?secret|private_?key|ssn|"
                        r"social_?security(_?number)?|card_?number|credit_?card(_?number)?|cvv|cvc|national_?id|passport(_?number)?)$")
_LOCAL_HOST = re.compile(r"(?i)^(localhost|127\.\d+\.\d+\.\d+|\[?::1\]?|0\.0\.0\.0|host\.docker\.internal|[\w-]+\.local|x)$")
_WILDCARD = {"", "ANY", "ALL", "*", "USE"}
_DOCS_ROUTE = re.compile(r"(?i)(^|/)(openapi(\.json|\.yaml)?|swagger[\w.\-]*|redoc|api-docs|docs)(/|$)")


@dataclass
class ContractResult:
    findings: list[EngineFinding] = field(default_factory=list)
    specs: list[dict[str, Any]] = field(default_factory=list)
    operations: list[dict[str, Any]] = field(default_factory=list)
    undocumented: list[dict[str, Any]] = field(default_factory=list)
    units: list[Unit] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    drift_assessed: bool = False

    def summary(self) -> dict[str, Any]:
        states = [o["state"] for o in self.operations]
        return {"spec_files": len(self.specs), "operations": len(self.operations), "matched": states.count("matched"),
                "documented_not_found": states.count("not_found_in_code"), "undocumented_routes": len(self.undocumented),
                "drift_assessed": self.drift_assessed,
                "files_not_analysed": [{"path": u.path, "reason": u.note} for u in self.units if not u.parsed][:50],
                "findings": len(self.findings), "rules": len(ALL_IDS)}


class _Lines:
    """Best-effort source positions: the spec is parsed to data, so lines are found by searching for the path key."""

    def __init__(self, text: str) -> None:
        self.lines = text.splitlines()
        self.paths: dict[str, int] = {}
        for i, ln in enumerate(self.lines, 1):
            m = re.match(r"""^\s*["']?(/[^"'\s]*?)["']?\s*:""", ln)
            if m:
                self.paths.setdefault(m.group(1), i)

    def of(self, path: str, method: str = "") -> int:
        start = self.paths.get(path, 1)
        if not method or start == 1:
            return start
        pat = re.compile(rf"""^\s*["']?{method.lower()}["']?\s*:""")
        for j in range(start, min(start + 400, len(self.lines))):
            if j > start and re.match(r"""^\s*["']?/""", self.lines[j]):
                break
            if pat.match(self.lines[j]):
                return j + 1
        return start


def _is_cleartext(url: str) -> bool:
    if not url.lower().startswith("http://"):
        return False
    host = urlsplit(url.replace("{", "x").replace("}", "x")).hostname or ""
    return not _LOCAL_HOST.match(host)


def _success_schemas(op: Op) -> list[Any]:
    return [s for code, schemas in op.responses.items() if code.startswith("2") or code in ("default", "2XX") for s in schemas]


def _static(spec: Spec, em: Emitter, ln: _Lines) -> None:
    root = spec.root
    first = 1
    if not spec.schemes:
        em.emit("CG-OAS-008", first, spec.file, "The document declares no securitySchemes, so no operation can be shown to require authentication.",
                confidence="needs_review", detail="no-schemes")
    for name, s in spec.schemes.items():
        t, line = s["type"], 1
        if t == "apikey" and s["in"] == "query":
            em.emit("CG-OAS-002", line, f"scheme {name}", f"Security scheme '{name}' sends an API key in the query string, where it is recorded in logs and referrers.",
                    confidence="probable", detail=f"{name}:query-key")
        elif (t == "http" and s["scheme"] == "basic") or t == "basic":
            em.emit("CG-OAS-002", line, f"scheme {name}", f"Security scheme '{name}' uses HTTP Basic, a static credential sent on every request.",
                    confidence="needs_review", severity="low", detail=f"{name}:basic")
        elif t == "oauth2" and any(f in ("implicit", "password") for f in s["flows"]):
            flow = next(f for f in s["flows"] if f in ("implicit", "password"))
            em.emit("CG-OAS-002", line, f"scheme {name}", f"Security scheme '{name}' offers the OAuth 2.0 {flow} flow, which current security guidance advises against.",
                    confidence="needs_review", severity="low", detail=f"{name}:{flow}")
    for u in spec.servers:
        if _is_cleartext(u):
            em.emit("CG-OAS-003", 1, f"server {u[:80]}", f"The server URL {u[:100]} uses http://, so clients built from the contract do not use TLS.",
                    confidence="probable", detail=u[:100])
    for op in spec.ops:
        line, res = ln.of(op.path, op.method), f"{op.method} {op.path}"
        mutating, public_path = op.method in MUTATING, bool(PUBLIC_PATH.search(op.path))
        if spec.schemes and op.public and not public_path:
            if mutating:
                em.emit("CG-OAS-001", line, res, f"{res} is documented with no security requirement" + (" (security: [] is explicit)" if op.explicit_security else "")
                        + "; it changes state, so callers are told they need no credentials.",
                        confidence="needs_review" if op.explicit_security else "potential", detail=res)
            elif op.method == "GET" and SENSITIVE_PATH.search(op.path):
                em.emit("CG-OAS-001", line, res, f"{res} is documented with no security requirement but its path suggests non-public data.",
                        confidence="needs_review", severity="low", detail=res)
        if op.method == "GET" and any(reader.schema_type(root, s) == "array" for s in _success_schemas(op)) \
                and not any(_PAGING.match(str(p.get("name", ""))) for p in op.params):
            em.emit("CG-OAS-004", line, res, f"{res} returns an array and documents no limit, page, offset or cursor parameter.",
                    confidence="needs_review", detail=res)
        if mutating:
            seen: set[str] = set()
            for s in op.request:
                for dotted, name, node in reader.walk_props(root, s):
                    if _PRIVILEGED.match(name) and not node.get("readOnly") and dotted not in seen:
                        seen.add(dotted)
                        em.emit("CG-OAS-005", line, res, f"The request body of {res} accepts '{dotted}', a property that normally carries privilege or ownership.",
                                confidence="needs_review", detail=f"{res}:{dotted}", extra={"property": dotted})
            arrays = [d for s in op.request for d, _n, node in reader.walk_props(root, s) if node.get("type") == "array" and "maxItems" not in node]
            arrays += ["(body)"] if any(reader.schema_type(root, s) == "array" and "maxItems" not in (reader.deref(root, s) or {}) for s in op.request) else []
            if arrays:
                em.emit("CG-OAS-007", line, res, f"The request body of {res} contains an array with no maxItems ({arrays[0]}).",
                        confidence="needs_review", detail=res, extra={"property": arrays[0]})
        seen_s: set[str] = set()
        for s in _success_schemas(op):
            for dotted, name, node in reader.walk_props(root, s):
                if _SENSITIVE.match(name) and not node.get("writeOnly") and dotted not in seen_s:
                    seen_s.add(dotted)
                    em.emit("CG-OAS-006", line, res, f"A successful response of {res} includes '{dotted}', which the contract describes as returned to the caller.",
                            confidence="potential", detail=f"{res}:{dotted}", extra={"property": dotted})


def _norm_keys(spec: Spec, op: Op) -> set[str]:
    p = reader.normalise_path(op.path)
    return {p, *(reader.normalise_path(b + p) for b in spec.base_paths)}


def analyze(files: list[SourceFile], endpoints: list[Endpoint] | None = None, checkpoint: Callable[[], None] = lambda: None) -> ContractResult:
    out = ContractResult()
    by_path = {f.path: f for f in files}
    specs: list[tuple[Spec, _Lines]] = []
    for sf in files:
        checkpoint()
        if not sf.path.lower().endswith(_SPEC_EXT) or not reader.looks_like_spec(sf.text):
            continue
        if len(specs) >= MAX_SPECS:
            out.warnings.append(f"more than {MAX_SPECS} API documents found; the rest were not analysed")
            break
        unit = Unit(sf.path, "openapi")
        try:
            spec = reader.read(sf.path, sf.text)
        except reader.SpecProblem as exc:
            unit.parsed, unit.note = False, f"not analysed: {str(exc)[:160]}"
            out.units.append(unit)
            continue
        ln = _Lines(sf.text)
        _static(spec, Emitter(sf.path, ln.lines, unit, RULES, "contract", "contract_kind"), ln)
        notes = []
        if spec.remote_refs:
            notes.append(f"{spec.remote_refs} remote $ref(s) not fetched")
        if spec.truncated:
            notes.append(f"only the first {reader.MAX_OPS} operations were read")
        unit.note = "; ".join(notes)
        out.units.append(unit)
        specs.append((spec, ln))
    drift_units: list[Unit] = []
    if specs:
        _drift(out, specs, endpoints or [], by_path, drift_units)
    for u in [*out.units, *drift_units]:
        out.findings.extend(u.findings)
    for spec, _ln in specs:
        out.specs.append({"file": spec.file, "kind": spec.kind, "version": spec.version, "title": spec.title, "operations": len(spec.ops),
                          "servers": spec.servers[:5], "security_schemes": sorted(spec.schemes)[:20]})
    if any(not u.parsed for u in out.units):
        out.warnings.append(f"{sum(1 for u in out.units if not u.parsed)} API document(s) could not be analysed (see the contract inventory)")
    return out


def _drift(out: ContractResult, specs: list[tuple[Spec, _Lines]], endpoints: list[Endpoint], by_path: dict[str, SourceFile], drift_units: list[Unit]) -> None:
    eps = [e for e in endpoints if e.method.upper() not in ("HEAD", "OPTIONS") and not _DOCS_ROUTE.search(e.path)]
    code: dict[str, list[Endpoint]] = {}
    for e in eps:
        code.setdefault(reader.normalise_path(e.path), []).append(e)

    def hits(spec: Spec, op: Op) -> list[Endpoint]:
        found: list[Endpoint] = []
        for k in _norm_keys(spec, op):
            found += [e for e in code.get(k, []) if e.method.upper() == op.method or e.method.upper() in _WILDCARD]
        return found

    relevant: list[tuple[Spec, _Lines]] = []
    for spec, ln in specs:
        if any(hits(spec, op) for op in spec.ops):
            relevant.append((spec, ln))
        elif eps:
            out.warnings.append(f"{spec.file} matches none of the {len(eps)} routes found in code; it is assumed to describe another service and drift was not assessed for it")
    out.drift_assessed = bool(relevant)
    matched_eps: set[int] = set()
    emitters: dict[str, Emitter] = {}

    def em_for(path: str, rel_text: SourceFile | None) -> Emitter:
        if path not in emitters:
            u = Unit(path, "openapi-drift")
            drift_units.append(u)
            emitters[path] = Emitter(path, rel_text.text.splitlines() if rel_text else [], u, RULES, "contract", "contract_kind")
        return emitters[path]

    rel_files = {s.file for s, _ in relevant}
    for spec, ln in specs:
        sem = em_for(spec.file, by_path.get(spec.file))
        for op in spec.ops:
            line = ln.of(op.path, op.method)
            found = hits(spec, op) if spec.file in rel_files else []
            state = "not_assessed" if spec.file not in rel_files else ("matched" if found else "not_found_in_code")
            rec: dict[str, Any] = {"spec": spec.file, "method": op.method, "path": op.path, "line": line, "operation_id": op.op_id, "deprecated": op.deprecated,
                                   "security": "optional" if op.optional_auth else ("required" if op.secured else "none"), "state": state, "code": None}
            if found:
                e = found[0]
                matched_eps.update(id(x) for x in found)
                rec["code"] = {"file": e.file, "line": e.line, "handler": e.handler, "auth": e.auth, "authz": e.authz}
                res = f"{op.method} {op.path}"
                x = {"spec_file": spec.file, "spec_line": str(line), "operation": res}
                if op.secured and not op.optional_auth and e.auth in ("none-detected", "public"):
                    em_for(e.file, by_path.get(e.file)).emit(
                        "CG-OAS-103", e.line, res, f"{spec.file} requires authentication for {res}, but {e.file} shows {'no authentication control' if e.auth == 'none-detected' else 'a route that looks intentionally public'} "
                        "(a gateway or middleware outside the repository could still enforce it).",
                        confidence="potential" if e.auth == "none-detected" else "needs_review", detail=res, extra=x)
                elif op.public and spec.schemes and e.auth == "required":
                    sem.emit("CG-OAS-104", line, res, f"{res} has no security requirement in the contract, but {e.file}:{e.line} requires authentication ({e.auth_evidence[:80]}).",
                             confidence="needs_review", detail=res, extra={**x, "code_file": e.file})
            elif state == "not_found_in_code" and not op.deprecated:
                sem.emit("CG-OAS-102", line, f"{op.method} {op.path}", f"{op.method} {op.path} is documented in {spec.file} but no route with that method and path was found in code.",
                         confidence="needs_review", detail=f"{op.method} {op.path}")
            out.operations.append(rec)
    if not relevant:
        return
    doc_methods: dict[str, set[str]] = {}
    for spec, _ in relevant:
        for op in spec.ops:
            for k in _norm_keys(spec, op):
                doc_methods.setdefault(k, set()).add(op.method)
    for e in eps:
        if id(e) in matched_eps:
            continue
        k = reader.normalise_path(e.path)
        other = doc_methods.get(k)
        res = f"{e.method} {e.path}"
        msg = f"{res} is registered in {e.file}:{e.line} but is not in the API contract"
        msg += f" (the path is documented for {', '.join(sorted(other))} only)." if other else "."
        out.undocumented.append({"method": e.method, "path": e.path, "file": e.file, "line": e.line, "handler": e.handler, "auth": e.auth,
                                 "path_documented_for": sorted(other or [])})
        em_for(e.file, by_path.get(e.file)).emit("CG-OAS-101", e.line, res, msg, confidence="needs_review", detail=res,
                                                  extra={"auth": e.auth})
