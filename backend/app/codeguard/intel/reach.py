"""Call-graph resolution and reachability classification.

Classification of a finding's enclosing function relative to the inventoried HTTP routes:

* ``confirmed_reachable``   – a route handler reaches it through ``confirmed`` call edges only
                              (or the finding sits in the handler itself).
* ``potentially_reachable`` – reached only through ambiguous, receiver-based or reference edges, or only from
                              module-level / non-HTTP start-up code, or it reads request input but no route reaches it.
* ``unreachable_in_scope``  – no route, start-up code or reference reaches it AND nothing in the analysed
                              code can invoke it dynamically (see ``unknown_reason`` for why we refuse otherwise).
* ``unknown``               – the analysis cannot say: unsupported language, not inside a function, no routes
                              inventoried, or dynamic dispatch / reflection / DI / plugins / decorators make an
                              unreached function possibly callable.

"Unreachable" is only ever "unreachable within the analysed scope".
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from app.codeguard.intel.symbols import (
    Func,
    Symbols,
    build_symbols_shared,
    call_end,
    with_anonymous_routes,
)
from app.codeguard.model import Endpoint, EngineFinding, SourceFile

STATES = ("confirmed_reachable", "potentially_reachable", "unreachable_in_scope", "unknown")
MAX_AMBIGUOUS = 8
MAX_DEPTH = 14
MAX_ROUTES = 2000
_BENIGN_DECORATORS = re.compile(r"^(?:staticmethod|classmethod|property|functools\.\w+|lru_cache|cache|cached_property|"
                                r"abstractmethod|override|typing\.\w+|dataclass|\w+\.setter|\w+\.getter)\b")
_HANDLER_LOC = re.compile(r"\s*\((?P<path>[^()]+?):(?P<line>\d+)\)\s*$")


@dataclass(frozen=True)
class Edge:
    src: str
    dst: str
    kind: str  # call | ref
    strength: str  # confirmed | potential
    line: int
    conditional: bool = False
    note: str = ""


@dataclass
class Root:
    entry: Endpoint
    fid: str
    synthetic: bool = False


@dataclass
class Resolved:
    edges: list[Edge] = field(default_factory=list)
    out: dict[str, list[Edge]] = field(default_factory=dict)
    unresolved_calls: int = 0
    too_ambiguous: int = 0


def _caller_path(caller: str) -> str:
    return caller.split("::")[0] if "::" in caller else caller.split(":", 1)[1]


def _dir(path: str) -> str:
    return path.rsplit("/", 1)[0] if "/" in path else ""


def _stem(path: str) -> str:
    return path.rsplit("/", 1)[-1].rsplit(".", 1)[0]


def _imports_file(sym: Symbols, from_path: str, target_path: str) -> bool:
    """Does `from_path` import/require/include `target_path` (by module path or file stem)?"""
    entries = sym.imports.get(from_path, {})
    stem = _stem(target_path)
    mod = target_path.rsplit(".", 1)[0].replace("/", ".")
    for alias, target in entries.items():
        t = target.split(":")[0] if not alias.startswith("line") else target
        t = t.lstrip(".")
        if alias.startswith("line"):
            if re.search(rf"[\"'/.\\\s]{re.escape(stem)}(?:[\"'.\s;]|$)", t):
                return True
        elif t and (mod.endswith(t) or t.endswith(mod) or t.split(".")[-1] == stem):
            return True
    return False


def _namespace_module(sym: Symbols, from_path: str, receiver: str) -> str:
    """Module stem a lexical file binds to `receiver`: `import * as r from './x'`, `import r from './x'`, `r = require('./x')`."""
    rx = re.compile(rf"(?:\*\s*as\s+|import\s+){re.escape(receiver)}\b[^'\"]*from\s*['\"]([^'\"]+)['\"]"
                    rf"|\b{re.escape(receiver)}\s*=\s*require\(\s*['\"]([^'\"]+)['\"]")
    for alias, target in sym.imports.get(from_path, {}).items():
        if alias.startswith("line"):
            m = rx.search(target)
            if m:
                return _stem(m.group(1) or m.group(2))
    return ""


def pick_def(sym: Symbols, from_path: str, name: str, receiver: str = "") -> str | None:
    """The single definition of `name` that code in `from_path` means: the only one, the only one in its own file, or the only
    one in a file it imports (through `receiver`'s import when the call is `receiver.name`). None when that stays ambiguous."""
    cands = sym.by_name.get(name, [])
    if receiver:
        mod = _namespace_module(sym, from_path, receiver)
        hit = [f for f in cands if mod and _stem(sym.funcs[f].path) == mod]
        return hit[0] if len(hit) == 1 else None
    if len(cands) == 1:
        return cands[0]
    for pick in ([f for f in cands if sym.funcs[f].path == from_path],
                 [f for f in cands if _imports_file(sym, from_path, sym.funcs[f].path)]):
        if len(pick) == 1:
            return pick[0]
    return None


def _nested_funcs(sym: Symbols) -> set[str]:
    """Functions whose line range lies inside another function of the same file."""
    out: set[str] = set()
    for fids in sym.by_file.values():
        stack: list[Func] = []
        for f in sorted((sym.funcs[x] for x in fids), key=lambda fn: (fn.start, -fn.end)):
            while stack and stack[-1].end < f.start:
                stack.pop()
            if stack and f.end <= stack[-1].end:
                out.add(f.fid)
            stack.append(f)
    return out


def resolve_calls(sym: Symbols) -> Resolved:
    res = Resolved()
    seen: dict[tuple[str, str], Edge] = {}

    def add(e: Edge) -> None:
        key = (e.src, e.dst)
        cur = seen.get(key)
        if cur is None or (cur.strength == "potential" and e.strength == "confirmed"):
            seen[key] = e

    nested = _nested_funcs(sym)
    for c in sym.calls:
        cands = [f for f in sym.by_name.get(c.name, ()) if f != c.caller]
        if not cands:
            res.unresolved_calls += 1
            continue
        cpath = _caller_path(c.caller)
        # a function declared inside another function (a helper in a handler factory) cannot be called from another file
        cands = [f for f in cands if f not in nested or sym.funcs[f].path == cpath]
        if not cands:
            res.unresolved_calls += 1
            continue
        caller_fn = sym.funcs.get(c.caller)
        caller_lang = caller_fn.language if caller_fn else next((f.language for f in sym.funcs.values() if f.path == cpath), "")
        # callee must be in the same language family
        cands = [f for f in cands if not caller_lang or sym.funcs[f].language == caller_lang] or []
        if not cands:
            res.unresolved_calls += 1
            continue
        strength = "potential"
        targets = cands
        note = ""
        if c.kind == "ref":
            note = "referenced as a value (callback, registration or alias)"
        elif c.receiver == "self" and caller_fn is not None:
            same = [f for f in cands if sym.funcs[f].path == cpath and sym.funcs[f].cls == caller_fn.cls]
            if len(same) == 1:
                targets, strength = same, "confirmed"
            elif same:
                targets, note = same, "overloaded method name"
        elif c.receiver == "":
            imported = sym.imports.get(cpath, {}).get(c.name, "")
            if imported and ":" in imported:  # python `from mod import name`
                mod = imported.split(":")[0].lstrip(".")
                hit = [f for f in cands if _stem(sym.funcs[f].path) == mod.split(".")[-1] or sym.funcs[f].path.rsplit(".", 1)[0].replace("/", ".").endswith(mod)]
                if len(hit) == 1:
                    targets, strength = hit, "confirmed"
            if strength != "confirmed":
                same_file = [f for f in cands if sym.funcs[f].path == cpath]
                if len(same_file) == 1:
                    targets, strength = same_file, "confirmed"
                elif len(cands) == 1:
                    only = sym.funcs[cands[0]]
                    near = only.path == cpath or _dir(only.path) == _dir(cpath) or _imports_file(sym, cpath, only.path)
                    targets, strength = cands, "confirmed" if near else "potential"
                    note = "" if near else "callee is in another directory and not imported by the caller"
                else:
                    imported_defs = [f for f in cands if _imports_file(sym, cpath, sym.funcs[f].path)]
                    if len(imported_defs) == 1:  # several definitions, but the caller imports exactly one of their files
                        targets, strength = imported_defs, "confirmed"
                    else:
                        note = "name is defined more than once"
        else:  # obj.name(...) or module.name(...)
            imported = sym.imports.get(cpath, {}).get(c.receiver, "")
            if imported:  # `import mod` / `import mod as m` -> module function call
                mod = imported.split(":")[-1].lstrip(".")
                hit = [f for f in cands if sym.funcs[f].path.rsplit(".", 1)[0].replace("/", ".").endswith(mod) or _stem(sym.funcs[f].path) == mod.split(".")[-1]]
                if len(hit) == 1:
                    targets, strength = hit, "confirmed"
            elif caller_lang != "python":  # `import * as ns from './x'` / `ns = require('./x')`, then ns.name(...)
                one = pick_def(sym, cpath, c.name, c.receiver)
                if one is not None:
                    targets, strength = [one], "confirmed"
            typ = sym.types.get(cpath, {}).get(c.receiver, "") if strength != "confirmed" else ""
            if typ:
                typed = [f for f in cands if sym.funcs[f].cls == typ]
                if typed:  # the receiver is declared as a class of this project: only that class's methods can be called
                    targets = typed
                    strength = "confirmed" if len(typed) == 1 else "potential"
                    note = "" if len(typed) == 1 else "overloaded method name"
                elif not any(typ in names for names in sym.classes.values()):
                    res.unresolved_calls += 1  # a library type (List, Statement, ...): not a call into this project
                    continue
            if strength != "confirmed":
                note = "call through a receiver object: the receiver type is not known"
        if len(targets) > MAX_AMBIGUOUS:
            res.too_ambiguous += 1
            continue
        if strength != "confirmed" and len(targets) > 1 and not note:
            note = "name is defined more than once"
        for t in targets:
            add(Edge(c.caller, t, c.kind, strength, c.line, c.conditional, note))
    res.edges = list(seen.values())
    for e in res.edges:
        res.out.setdefault(e.src, []).append(e)
    return res


# --------------------------------------------------------------------------------------- roots

def _parse_handler(handler: str) -> tuple[str, str, str]:
    """(class, name, 'path:line' hint) from the many handler spellings the API inventory produces."""
    hint = ""
    m = _HANDLER_LOC.search(handler)
    if m:
        hint = f"{m.group('path')}:{m.group('line')}"
        handler = handler[:m.start()]
    handler = handler.strip()
    parts = re.split(r"@|#|::|\.", handler)
    parts = [p for p in parts if p]
    if not parts:
        return "", "", hint
    return (parts[-2] if len(parts) > 1 else ""), parts[-1], hint


def _family(language: str) -> str:
    return "js" if language in ("javascript", "typescript") else language


def route_roots(sym: Symbols, endpoints: list[Endpoint]) -> tuple[list[Root], list[Endpoint]]:
    roots: list[Root] = []
    unresolved: list[Endpoint] = []
    for ep in endpoints[:MAX_ROUTES]:
        cls, name, hint = _parse_handler(ep.handler)
        fid = ""
        if name.lower() == ep.method.lower() and not cls[:1].isupper():  # `router.get('/')`: a registration label, not a handler name
            name = ""
        if name:
            family = _family(next((sym.funcs[f].language for f in sym.by_file.get(ep.file, ())), ""))
            cands = [sym.funcs[f] for f in sym.by_name.get(name, ())
                     if not family or _family(sym.funcs[f].language) == family]
            in_file = [f for f in cands if f.path == ep.file]
            by_cls = [f for f in cands if f.cls == cls] if cls else []  # `UsersController#update`: the class names the file
            pool = (in_file or ([f for f in cands if hint.startswith(f.path + ":")] if hint else [])
                    or (by_cls if len(by_cls) == 1 else []) or (cands if len(cands) == 1 else []))
            if cls:
                narrowed = [f for f in pool if f.cls == cls]
                pool = narrowed or pool
            if len(pool) > 1 and ep.file == pool[0].path:
                near = [f for f in pool if f.start <= ep.line + 40 and f.end >= ep.line - 40]
                pool = near or pool
            if len(pool) == 1:
                fid = pool[0].fid
        if not fid:
            synth = sym.enclosing(ep.file, ep.line)
            label = f"<route {ep.method} {ep.path}>"
            if synth is not None and synth.name == label:
                fid = synth.fid
        if fid:
            roots.append(Root(ep, fid))
        else:
            unresolved.append(ep)
    return roots, unresolved


_INLINE_FN = re.compile(r"=>|\bfunction\b|\bfunc\b|\blambda\b|->|\bdo\b")


def _is_empty_synthetic(fn: Func, lines: list[str] | None = None) -> bool:
    """A synthetic inline handler whose registration holds no function (`app.get('/x', auth())`): nothing was joined."""
    if not fn.name.startswith("<route"):
        return False
    if lines is None:
        return fn.end <= fn.start
    return not any(_INLINE_FN.search(lines[i - 1]) for i in range(fn.start, min(fn.end, len(lines)) + 1))


def join_routes(sym: Symbols, endpoints: list[Endpoint], texts: dict[str, str]) -> tuple[list[Root], list[Endpoint]]:
    """Route -> handler function, one Root per joined route. On top of `route_roots`:

    * a wrapped handler in the registration statement (`app.put('/x', asyncHandler(applyCoupon()))`, a namespaced
      reference `asyncHandler(passkey.loginVerify)`, a registration spread over lines): the innermost name that resolves
      to one definition, using the registering file's imports when the name is defined more than once;
    * the method just below the registration (an annotation such as @PostMapping sits above its method);
    * every later registration of the same method and path in that file (Express chains them).

    A handler factory (`function addItem() { return async (req, res) => {...} }`) needs nothing extra: function ranges
    follow braces, so the returned closure is inside the factory and outside helpers the factory defines first.

    A synthetic inline handler whose registration holds no function (`app.get('/x', auth())`) counts as not joined."""
    roots, unresolved = route_roots(sym, endpoints)
    joined: list[Root] = []
    lines_of: dict[str, list[str]] = {}
    for r in roots:
        fn = sym.funcs[r.fid]
        text = texts.get(fn.path)
        if r.entry.framework != "php-script" and _is_empty_synthetic(fn, lines_of.setdefault(fn.path, text.splitlines()) if text is not None else None):
            unresolved.append(r.entry)
        else:
            joined.append(r)
    still: list[Endpoint] = []
    for ep in unresolved:
        text = texts.get(ep.file)
        if text is not None:
            fid = _registration_handler(sym, ep, lines_of.setdefault(ep.file, text.splitlines()), ep.line)
            if fid is not None:
                joined.append(Root(ep, fid, synthetic=True))
                continue
        below = [sym.funcs[f] for f in sym.by_file.get(ep.file, []) if ep.line < sym.funcs[f].start <= ep.line + 6
                 and not sym.funcs[f].name.startswith("<route")]
        if below:
            joined.append(Root(ep, min(below, key=lambda f: f.start).fid, synthetic=True))
        else:
            still.append(ep)
    # Express-style chains register one method + path several times (`app.post('/x', a())` ... `app.post('/x', b())`);
    # the inventory keeps one endpoint, so every later registration's handler is another root of that route.
    for ep in [r.entry for r in joined] + still:
        ls = lines_of.get(ep.file) or (texts[ep.file].splitlines() if ep.file in texts else [])
        lines_of.setdefault(ep.file, ls)
        raw = re.search(r"\(\s*['\"`]([^'\"`]*)['\"`]", ep.handler)
        if not ls or not raw or not ep.method.isalpha():
            continue
        reg_rx = re.compile(rf"\.{ep.method.lower()}\(\s*['\"`]{re.escape(raw.group(1))}['\"`]\s*[,)]")
        have = {r.fid for r in joined if r.entry is ep}
        for k, line in enumerate(ls, 1):
            if k == ep.line or not reg_rx.search(line) or line.lstrip().startswith(("//", "/*", "*")):
                continue
            fid = _registration_handler(sym, ep, ls, k)
            if fid is not None and fid not in have:
                have.add(fid)
                joined.append(Root(ep, fid, synthetic=True))
    still = [ep for ep in still if not any(r.entry is ep for r in joined)]
    return joined, still


def _registration_handler(sym: Symbols, ep: Endpoint, ls: list[str], line: int) -> str | None:
    """The handler a registration statement at `line` names: the innermost call `name(` or namespaced reference `ns.name`
    that resolves to one definition (see `pick_def`), e.g. `app.put('/x', asyncHandler(applyCoupon()))` -> applyCoupon."""
    reg = ls[line - 1] if 0 < line <= len(ls) else ""
    if not reg:
        return None
    # a registration spread over lines (`app.post('/x',\n  limiter,\n  ns.handler())`): read up to its closing
    # parenthesis, but not into an inline closure, whose calls are the handler's body, not the handler
    close = call_end(ls, line)
    if close and close > line and not re.search(r"=>|\bfunction\b", reg):
        for k in range(line, min(close, line + 8)):
            if re.search(r"=>|\bfunction\b", ls[k]):
                break
            reg += " " + ls[k].strip()
    raw = re.search(r"\(\s*['\"`]([^'\"`]*)['\"`]", reg)
    tail = reg[raw.end():] if raw else reg
    named = []
    for m in re.finditer(r"(?:([A-Za-z_$][\w$]*)\.)?([A-Za-z_$][\w$]*)(\s*\()?", tail):
        recv, name, called = m.group(1) or "", m.group(2), bool(m.group(3))
        if not called and not recv:
            continue
        fid = pick_def(sym, ep.file, name) if called and not recv else None
        if fid is None and recv:
            # `sessionHandler.displayLoginPage` names a method of an instance held in a variable: a receiver that is not a class
            # or module, so the method name alone must identify the one definition
            fid = pick_def(sym, ep.file, name, recv) or (pick_def(sym, ep.file, name) if called or len(name) >= 5 else None)
        if fid is not None:
            named.append(fid)
    return named[-1] if named else None


def symbols_and_roots(files: list[SourceFile], endpoints: list[Endpoint],
                      checkpoint: Callable[[], None] = lambda: None) -> tuple[Symbols, list[Root], list[Endpoint]]:
    """Build the symbol table and join routes to handlers. Routes still unjoined in a lexical language get a synthetic
    inline-handler function at their registration line (closures such as `app.post('/x', (req, res) => {...})`)."""
    texts = {f.path: f.text for f in files}
    sym = build_symbols_shared(files, checkpoint)
    roots, unresolved = join_routes(sym, endpoints, texts)
    lang = {f.path: f.language for f in files}
    anon: dict[str, list[tuple[str, int]]] = {}
    for ep in unresolved:
        if lang.get(ep.file, "python") != "python":
            anon.setdefault(ep.file, []).append((f"<route {ep.method} {ep.path}>", ep.line))
    if anon:
        sym = with_anonymous_routes(sym, files, anon, checkpoint)
        roots, unresolved = join_routes(sym, endpoints, texts)
    return sym, roots, unresolved


# ------------------------------------------------------------------------------------- traversal

@dataclass
class Reach:
    """BFS tree from one root. parent maps fid -> (parent fid, edge)."""
    root: Root
    confirmed: dict[str, tuple[str, Edge] | None]
    potential: dict[str, tuple[str, Edge] | None]


def _bfs(start: str, out: dict[str, list[Edge]], only_confirmed: bool) -> dict[str, tuple[str, Edge] | None]:
    parent: dict[str, tuple[str, Edge] | None] = {start: None}
    depth = {start: 0}
    q: deque[str] = deque([start])
    while q:
        cur = q.popleft()
        if depth[cur] >= MAX_DEPTH:
            continue
        for e in out.get(cur, ()):
            if e.dst in parent or (only_confirmed and e.strength != "confirmed"):
                continue
            parent[e.dst] = (cur, e)
            depth[e.dst] = depth[cur] + 1
            q.append(e.dst)
    return parent


def reach_from_roots(roots: list[Root], res: Resolved) -> list[Reach]:
    return [Reach(r, _bfs(r.fid, res.out, True), _bfs(r.fid, res.out, False)) for r in roots]


def path_to(tree: dict[str, tuple[str, Edge] | None], target: str) -> list[tuple[str, Edge | None]]:
    """Root-first list of (fid, edge that led into it)."""
    out: list[tuple[str, Edge | None]] = []
    cur: str | None = target
    while cur is not None:
        link = tree[cur]
        out.append((cur, link[1] if link else None))
        cur = link[0] if link else None
    out.reverse()
    return out


# -------------------------------------------------------------------------------- classification

@dataclass
class FindingReach:
    fingerprint: str
    state: str
    reason: str
    function: str = ""
    entry: dict[str, Any] | None = None
    exposure: str = "unknown"  # unauthenticated | authenticated | unknown
    path: list[dict[str, Any]] = field(default_factory=list)
    conditional_edges: int = 0
    other_entries: int = 0
    source_to_sink: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {"fingerprint": self.fingerprint, "state": self.state, "reason": self.reason, "function": self.function,
                "entry": self.entry, "exposure": self.exposure, "path": self.path, "conditional_edges": self.conditional_edges,
                "other_entries": self.other_entries, "source_to_sink": self.source_to_sink}


def exposure_of(ep: Endpoint) -> str:
    if ep.auth in ("none-detected", "public"):
        return "unauthenticated"
    if ep.auth == "required":
        return "authenticated"
    return "unknown"


def _entry_dict(ep: Endpoint) -> dict[str, Any]:
    return {"method": ep.method, "path": ep.path, "file": ep.file, "line": ep.line, "handler": ep.handler,
            "auth": ep.auth, "auth_evidence": ep.auth_evidence, "authz": ep.authz, "framework": ep.framework}


def _step(sym: Symbols, fid: str, edge: Edge | None) -> dict[str, Any]:
    f = sym.funcs[fid]
    label = "(inline route handler)" if f.name.startswith("<route ") else f.qual
    return {"fid": fid, "function": label, "file": f.path, "line": f.start, "via": (
        {"kind": edge.kind, "strength": edge.strength, "line": edge.line, "conditional": edge.conditional, "note": edge.note}
        if edge else None)}


def _rank(r: Reach, target: str, mode: str) -> tuple[int, int, int]:
    tree = r.confirmed if mode == "confirmed" else r.potential
    depth = len(path_to(tree, target))
    ex = exposure_of(r.root.entry)
    return (0 if ex == "unauthenticated" else 1 if ex == "unknown" else 2, depth, 0)


def best_route_path(reaches: list[Reach], target: str, mode: str) -> tuple[Reach, list[tuple[str, Edge | None]], int] | None:
    best: tuple[tuple[int, int, int], Reach] | None = None
    n = 0
    for r in reaches:
        tree = r.confirmed if mode == "confirmed" else r.potential
        if target in tree:
            n += 1
            k = _rank(r, target, mode)
            if best is None or k < best[0]:
                best = (k, r)
    if best is None:
        return None
    tree = best[1].confirmed if mode == "confirmed" else best[1].potential
    return best[1], path_to(tree, target), n


def _string_mentioned(name: str, files: list[SourceFile]) -> bool:
    rx = re.compile(rf"""["'`]{re.escape(name)}["'`]""")
    return any(rx.search(f.text) for f in files)


def classify(findings: list[EngineFinding], sym: Symbols, res: Resolved, reaches: list[Reach],
             roots: list[Root], endpoints: list[Endpoint], files: list[SourceFile],
             supported_languages: frozenset[str]) -> list[FindingReach]:
    out: list[FindingReach] = []
    inbound: dict[str, list[Edge]] = {}
    for e in res.edges:
        inbound.setdefault(e.dst, []).append(e)
    root_fids = {r.fid for r in roots}
    by_path = {f.path: f for f in files}
    strong_dynamic = {p for p, ms in sym.dynamic.items() if {"reflection", "eval", "plugin-loading"} & set(ms)}
    # script-per-URL PHP: a page is its own file, and the files it includes run as part of it
    script_of: dict[str, tuple[Endpoint, bool]] = {}
    for ep in endpoints:
        if ep.framework == "php-script":
            script_of.setdefault(ep.file, (ep, True))
            for inc in ep.includes:
                script_of.setdefault(inc, (ep, False))
    reg_at: dict[tuple[str, int], Endpoint] = {}
    for ep in endpoints:
        reg_at.setdefault((ep.file, ep.line), ep)
    for f in findings:
        fp = f.fingerprint
        s2s = bool(f.trace) and any(t.kind == "source" for t in f.trace) and any(t.kind == "sink" for t in f.trace) \
            and f.extra.get("source_kind", "http") == "http"
        sf = by_path.get(f.path)
        fn = sym.enclosing(f.path, f.line) if f.line else None
        reg = reg_at.get((f.path, f.line)) if f.line else None
        if reg is not None and (fn is None or fn.name.startswith("<route")):
            # a finding about the route itself (missing authorization on `app.delete('/x', ...)`): the route is the entry
            out.append(FindingReach(fp, "confirmed_reachable", "the finding is on the route's registration, so it applies to that route",
                                    fn.qual if fn else "", _entry_dict(reg), exposure_of(reg), [], 0, 0, s2s))
            continue
        if sf is not None and sf.language not in supported_languages and fn is None:
            out.append(FindingReach(fp, "unknown", f"{sf.language or 'this file type'} is not covered by the call graph", source_to_sink=s2s))
            continue
        hit_script = script_of.get(f.path)
        if hit_script is not None and f.line:
            sep, direct = hit_script
            if direct and (fn is None or fn.name.startswith("<route")):
                out.append(FindingReach(fp, "confirmed_reachable", "the file is a script requested directly by URL, so its top-level code runs on every request",
                                        fn.qual if fn else "", _entry_dict(sep), exposure_of(sep), [], 0, 0, s2s))
                continue
            if not direct and fn is None:
                out.append(FindingReach(fp, "potentially_reachable", f"file included by the page {sep.path}; the include may be conditional or chosen at run time",
                                        "", _entry_dict(sep), exposure_of(sep), [], 0, 0, s2s))
                continue
        if fn is None:
            reason = ("finding is not inside an analysed function (configuration, dependency, secret, module-level code or "
                      "unsupported language), so call-graph reachability does not apply")
            out.append(FindingReach(fp, "unknown", reason, source_to_sink=s2s))
            continue
        hit = best_route_path(reaches, fn.fid, "confirmed")
        if hit is not None:
            r, p, n = hit
            conds = sum(1 for _, e in p if e is not None and e.conditional)
            out.append(FindingReach(
                fp, "confirmed_reachable",
                "reached from the route handler through resolved calls only" if len(p) > 1 else "the finding is inside the route handler",
                fn.qual, _entry_dict(r.root.entry), exposure_of(r.root.entry), [_step(sym, x, e) for x, e in p], conds, n - 1, s2s))
            continue
        hit = best_route_path(reaches, fn.fid, "potential")
        if hit is not None:
            r, p, n = hit
            weak = [e for _, e in p if e is not None and e.strength != "confirmed"]
            why = "; ".join(sorted({e.note or "reference edge" for e in weak}))[:300]
            out.append(FindingReach(
                fp, "potentially_reachable", f"reached only through uncertain edges ({why})", fn.qual, _entry_dict(r.root.entry),
                exposure_of(r.root.entry), [_step(sym, x, e) for x, e in p], sum(1 for _, e in p if e and e.conditional), n - 1, s2s))
            continue
        callers = inbound.get(fn.fid, [])
        startup = [e for e in callers if e.src.startswith("<module>:")]
        nonroute = [e for e in callers if e.src not in root_fids]
        if startup or (callers and nonroute):
            via = "module-level (start-up) code" if startup else "other functions that no HTTP route reaches"
            out.append(FindingReach(fp, "potentially_reachable", f"called from {via}; no inventoried HTTP route reaches it",
                                    fn.qual, source_to_sink=s2s))
            continue
        if s2s:
            out.append(FindingReach(fp, "potentially_reachable",
                                    "reads request input but no inventoried route reaches it (route registration may be dynamic)",
                                    fn.qual, source_to_sink=True))
            continue
        # not reached: unreachable only when nothing can invoke it dynamically
        reasons: list[str] = []
        if not roots:
            reasons.append("no HTTP routes were inventoried, so entry points are unknown")
        if fn.language not in supported_languages:
            reasons.append(f"{fn.language} is not covered by the call graph")
        if fn.language == "python":
            deco = [d for d in fn.decorators if not _BENIGN_DECORATORS.match(d)]
            if deco:
                reasons.append(f"decorated ({deco[0][:40]}): decorators can register the function with a framework")
        elif fn.start > 1 and by_path.get(fn.path) is not None:
            prev = by_path[fn.path].text.splitlines()[max(0, fn.start - 3):fn.start - 1]
            if any(re.match(r"\s*(@|\[[A-Z]|#\[)", ln) for ln in prev):
                reasons.append("annotated/attributed: the framework may invoke it")
        if fn.path in sym.dynamic:
            reasons.append(f"its file uses dynamic dispatch ({', '.join(sym.dynamic[fn.path])})")
        if strong_dynamic:
            reasons.append(f"reflection/eval/plugin loading exists in the repository ({len(strong_dynamic)} file(s))")
        if _string_mentioned(fn.name, files):
            reasons.append("the function name appears as a string (possible dynamic lookup or route table)")
        if fn.name in {"main", "handler", "lambda_handler", "run", "execute", "__call__", "__init__", "setup", "init"} \
                or fn.name.startswith(("test_", "Test", "on", "handle")):
            reasons.append(f"'{fn.name}' looks like an entry point or framework callback")
        if reasons:
            out.append(FindingReach(fp, "unknown", "; ".join(reasons)[:500], fn.qual, source_to_sink=s2s))
        else:
            out.append(FindingReach(fp, "unreachable_in_scope",
                                    "no route, start-up code or reference in the analysed files reaches this function, and no dynamic "
                                    "dispatch marker could invoke it. This is a statement about the analysed scope only",
                                    fn.qual, source_to_sink=s2s))
    return out
