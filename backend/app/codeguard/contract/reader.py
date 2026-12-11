"""Bounded reader for OpenAPI 3.0/3.1 and Swagger 2.0 documents found in a repository.

Parsing reuses the safe loader of the API-security scanner (JSON, or YAML via `safe_load` only, with size, node and
depth caps). Unlike that scanner's `load_spec`, `$ref` is NOT expanded into a copy of the document, because a spec with
chained references can expand exponentially; local references are followed one at a time, with hop, depth and node
budgets, and remote references are never fetched.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from app.scanners.apisec import spec as loader

METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
MAX_OPS = 3000
MAX_HOPS = 16
MAX_SCHEMA_DEPTH = 6
MAX_SCHEMA_NODES = 400
_PARAM_TOKEN = re.compile(r"\{[^}/]*\}|<[^>/]*>|:[A-Za-z_]\w*|\[[^\]/]*\]")


class SpecProblem(ValueError):
    """The document looks like a spec but cannot be read safely; the message is shown to the user."""


@dataclass
class Op:
    method: str
    path: str
    op_id: str
    deprecated: bool
    security: list[dict[str, Any]]  # effective requirements after the global default
    explicit_security: bool  # the operation itself declared `security`
    params: list[dict[str, Any]]
    request: list[Any]  # request body schemas
    responses: dict[str, list[Any]]  # status -> schemas

    @property
    def secured(self) -> bool:
        return any(bool(r) for r in self.security)

    @property
    def optional_auth(self) -> bool:
        return any(not r for r in self.security) and self.secured

    @property
    def public(self) -> bool:
        return not self.secured


@dataclass
class Spec:
    file: str
    kind: str  # openapi3 | swagger2
    version: str
    title: str
    root: dict[str, Any]
    ops: list[Op] = field(default_factory=list)
    servers: list[str] = field(default_factory=list)
    schemes: dict[str, dict[str, Any]] = field(default_factory=dict)
    base_paths: list[str] = field(default_factory=list)
    remote_refs: int = 0
    truncated: bool = False


def normalise_path(p: str) -> str:
    """Collapse every parameter notation ({id}, :id, <int:id>, [id]) to {} so spec and code paths compare."""
    p = p.split("?")[0].strip()
    p = _PARAM_TOKEN.sub("{}", p)
    p = re.sub(r"/{2,}", "/", p)
    return p.rstrip("/") or "/"


def deref(root: dict[str, Any], node: Any) -> dict[str, Any] | None:
    """Follow local `$ref`s one hop at a time. Remote, unresolved or cyclic references give None."""
    hops = 0
    while isinstance(node, dict) and isinstance(node.get("$ref"), str):
        ref = node["$ref"]
        if not ref.startswith("#/") or hops >= MAX_HOPS:
            return None
        cur: Any = root
        for raw in ref[2:].split("/"):
            part = raw.replace("~1", "/").replace("~0", "~")
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return None
        node, hops = cur, hops + 1
    return node if isinstance(node, dict) else None


def walk_props(root: dict[str, Any], schema: Any, budget: list[int] | None = None, depth: int = 0, prefix: str = "",
               path: frozenset[int] = frozenset()) -> Iterator[tuple[str, str, dict[str, Any]]]:
    """Yield (dotted path, property name, resolved property schema) through allOf/oneOf/anyOf, properties and items."""
    budget = budget if budget is not None else [MAX_SCHEMA_NODES]
    s = deref(root, schema)
    if s is None or depth > MAX_SCHEMA_DEPTH or id(s) in path or budget[0] <= 0:
        return
    path = path | {id(s)}
    for comb in ("allOf", "oneOf", "anyOf"):
        for sub in s.get(comb) or []:
            yield from walk_props(root, sub, budget, depth + 1, prefix, path)
    props = s.get("properties")
    if isinstance(props, dict):
        for name, sub in props.items():
            budget[0] -= 1
            rs = deref(root, sub)
            if rs is None or budget[0] <= 0:
                continue
            yield f"{prefix}{name}", str(name), rs
            yield from walk_props(root, rs, budget, depth + 1, f"{prefix}{name}.", path)
    if "items" in s:
        yield from walk_props(root, s["items"], budget, depth + 1, f"{prefix}[].", path)


def schema_type(root: dict[str, Any], schema: Any) -> str:
    s = deref(root, schema)
    return str(s.get("type", "")) if s else ""


def looks_like_spec(text: str) -> bool:
    """Cheap precheck on the leading part of a file so ordinary JSON/YAML is never parsed as a spec."""
    return bool(re.search(r"(?m)^\s*[\"']?(openapi|swagger)[\"']?\s*:\s*[\"']?[23]\.", text[:4000]))


def _server_urls(doc: dict[str, Any], kind: str) -> list[str]:
    out: list[str] = []
    if kind == "openapi3":
        for s in doc.get("servers") or []:
            if isinstance(s, dict) and isinstance(s.get("url"), str):
                out.append(s["url"])
    else:
        host, base = str(doc.get("host") or ""), str(doc.get("basePath") or "")
        schemes = doc.get("schemes") if isinstance(doc.get("schemes"), list) else []
        if host:
            out.extend(f"{sc}://{host}{base}" for sc in (schemes or ["http"]))
        elif base:
            out.append(base)
    return out[:20]


def _schemes(doc: dict[str, Any], kind: str) -> dict[str, dict[str, Any]]:
    raw = (doc.get("components") or {}).get("securitySchemes") if kind == "openapi3" else doc.get("securityDefinitions")
    out: dict[str, dict[str, Any]] = {}
    if isinstance(raw, dict):
        for name, s in raw.items():
            s = deref(doc, s)
            if s is None:
                continue
            flows = list(s["flows"]) if isinstance(s.get("flows"), dict) else ([str(s["flow"])] if s.get("flow") else [])
            out[str(name)] = {"type": str(s.get("type", "")).lower(), "scheme": str(s.get("scheme", "")).lower(),
                              "in": str(s.get("in", "")).lower(), "flows": flows}
    return out


def read(path: str, raw_text: str) -> Spec:
    """Parse one document. Raises SpecProblem when it is not a supported or safely readable spec."""
    try:
        doc = loader.load_document(raw_text.encode("utf-8"))
        if not isinstance(doc, dict):
            raise loader.SpecError("top-level value is not a mapping")
        loader._check_bounds(doc, 0, [0])  # noqa: SLF001 - shared bounds check, same limits as the scanner
        kind, version = loader.detect_kind(doc)
    except loader.SpecError as exc:
        raise SpecProblem(str(exc)) from exc
    info: dict[str, Any] = doc["info"] if isinstance(doc.get("info"), dict) else {}
    spec = Spec(path, kind, version, str(info.get("title", ""))[:120], doc)
    spec.servers = _server_urls(doc, kind)
    spec.schemes = _schemes(doc, kind)
    for u in spec.servers:
        base = urlsplit(u.replace("{", "x").replace("}", "x")).path
        if base and base != "/":
            spec.base_paths.append(normalise_path(base))
    global_sec: list[Any] = doc["security"] if isinstance(doc.get("security"), list) else []
    paths: dict[Any, Any] = doc["paths"] if isinstance(doc.get("paths"), dict) else {}
    for p, raw_item in paths.items():
        item = deref(doc, raw_item)
        if item is None or not isinstance(p, str):
            continue
        shared = [x for x in (deref(doc, q) for q in item.get("parameters") or []) if x]
        for m in METHODS:
            op = item.get(m)
            if not isinstance(op, dict):
                continue
            if len(spec.ops) >= MAX_OPS:
                spec.truncated = True
                break
            params = shared + [x for x in (deref(doc, q) for q in op.get("parameters") or []) if x]
            explicit = isinstance(op.get("security"), list)
            sec = [r for r in op["security"] if isinstance(r, dict)] if explicit else [r for r in global_sec if isinstance(r, dict)]
            request: list[Any] = []
            rb: dict[str, Any] | None = deref(doc, op.get("requestBody")) if kind == "openapi3" else None
            if rb:
                request = [c.get("schema") for c in (rb.get("content") or {}).values() if isinstance(c, dict) and c.get("schema")]
            request += [q.get("schema") for q in params if q.get("in") == "body" and q.get("schema")]
            responses: dict[str, list[Any]] = {}
            for code, raw_resp in (op["responses"].items() if isinstance(op.get("responses"), dict) else []):
                resp = deref(doc, raw_resp)
                if not resp:
                    continue
                if kind == "openapi3":
                    responses[str(code)] = [c.get("schema") for c in (resp.get("content") or {}).values() if isinstance(c, dict) and c.get("schema")]
                else:
                    responses[str(code)] = [resp["schema"]] if resp.get("schema") else []
            spec.ops.append(Op(m.upper(), p, str(op.get("operationId", ""))[:100], bool(op.get("deprecated")), sec, explicit, params, request, responses))
    spec.remote_refs = len(re.findall(r"\"?\$ref\"?\s*:\s*[\"']?(?!#)[A-Za-z./]", raw_text))
    return spec
