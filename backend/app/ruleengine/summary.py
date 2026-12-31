"""Per-function taint summaries: what a call to a function does with the values it is given.

Each function is analysed once per parameter with that parameter alone seeded as a synthetic
source, and once with no seed to see what it returns on its own. The result says which arguments
reach a sink inside the function, which arguments flow to the return value, and whether the
return value is tainted by a source whatever the arguments are. A synthetic parameter origin never
becomes a finding: it is only recorded here.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.ruleengine.match import Budget, Match
from app.ruleengine.taint import (
    CALLS,
    CONTAINERS,
    FUNC_TYPES,
    NestTooDeep,
    TaintSpec,
    _Flow,
    _snippet,
)

MAX_PARAMS = 12
MAX_CALL_DEPTH = 4
CLASS_TYPES = frozenset({"class_definition", "class_declaration", "class"})
SELF_NAMES = frozenset({"self", "cls"})
Trace = tuple[tuple[int, str, str], ...]


@dataclass(frozen=True)
class Summary:
    qual: str
    path: str
    #: parameter names without `self`/`cls`; `*args` and `**kw` keep their stars, a bare `*`
    #: (keyword-only marker) is kept as "*", a destructured parameter is ""
    params: tuple[str, ...]
    param_sinks: dict[int, Trace]
    returns_source: Trace | None
    returns_params: frozenset[int]
    #: the summary cannot model this function (nested functions, generators, starred or
    #: destructured parameters, too many parameters): callers fall back to plain propagation
    opaque: bool = False


def _text(node: Any) -> str:
    return node.text.decode("utf-8", "replace")


def _param_name(p: Any) -> str:
    t = p.type
    if t == "identifier":
        return _text(p)
    if t in ("default_parameter", "typed_default_parameter"):
        n = p.child_by_field_name("name")
        return _text(n) if n is not None else ""
    if t == "typed_parameter":
        for c in p.named_children:
            if c.type == "identifier":
                return _text(c)
            if c.type in ("list_splat_pattern", "dictionary_splat_pattern"):
                return _param_name(c)
        return ""
    if t == "list_splat_pattern":
        return "*" + "".join(_text(c) for c in p.named_children if c.type == "identifier")
    if t == "dictionary_splat_pattern":
        return "**" + "".join(_text(c) for c in p.named_children if c.type == "identifier")
    if t in ("keyword_separator",):
        return "*"
    if t == "assignment_pattern":
        left = p.child_by_field_name("left")
        return _param_name(left) if left is not None else ""
    if t == "rest_pattern":
        return "*" + "".join(_text(c) for c in p.named_children if c.type == "identifier")
    if t in ("required_parameter", "optional_parameter"):
        pat = p.child_by_field_name("pattern")
        if pat is not None:
            return (
                "*" + _param_name(pat.named_children[0])
                if pat.type == "rest_pattern" and pat.named_children
                else _param_name(pat)
            )
        return ""
    return ""  # destructured or unsupported: keeps its position, cannot be seeded


def _params(fn: Any, in_class: bool) -> tuple[str, ...]:
    plist = fn.child_by_field_name("parameters")
    if plist is None:
        single = fn.child_by_field_name("parameter")  # `x => ...`
        names = [_text(single)] if single is not None and single.type == "identifier" else []
    else:
        names = [
            _param_name(c)
            for c in plist.named_children
            if c.type not in ("positional_separator", "comment")
        ]
    if in_class and names and names[0] in SELF_NAMES:
        names = names[1:]
    return tuple(names[: MAX_PARAMS * 2])


def _qualified_name(fn: Any) -> tuple[str, bool] | None:
    """`name` or `Class.name` for a named function; None for anonymous ones."""
    name = fn.child_by_field_name("name")
    if name is None:
        parent = fn.parent
        if parent is not None and parent.type == "variable_declarator":
            name = parent.child_by_field_name("name")
        elif parent is not None and parent.type == "assignment_expression":
            name = parent.child_by_field_name("left")
        if name is None or name.type != "identifier":
            return None
    text = _text(name)
    cls: list[str] = []
    in_class = False
    p, direct = fn.parent, True
    while p is not None:
        if p.type in CLASS_TYPES:
            n = p.child_by_field_name("name")
            if n is not None:
                cls.append(_text(n))
            in_class = in_class or direct
        elif p.type in FUNC_TYPES:
            n = p.child_by_field_name("name")
            if n is not None:  # a nested function is not callable by its bare name
                cls.append(_text(n))
            direct = False
        elif p.type not in ("block", "class_body", "decorated_definition"):
            direct = False
        p = p.parent
    return ".".join([*reversed(cls), text]), in_class


def _enclosing(node: Any) -> Any:
    p = node.parent
    while p is not None and p.type not in FUNC_TYPES:
        p = p.parent
    return p


@dataclass(frozen=True)
class _Ctx:
    source: bytes
    budget: Budget
    san: set[tuple[int, int]]
    summaries: dict[str, Summary] | None = None


def _analyse(
    ctx: _Ctx, fn: Any, body: Any, sinks: list[Match], seed: dict[str, Any], sources: dict[Any, Any]
) -> _Flow:
    flow = _Flow(ctx.source, ctx.budget, sources, ctx.san, sinks, ctx.summaries)
    for m in sinks:
        flow.scope_of[id(m)] = fn.id
    env = dict(seed)
    if body.type in CONTAINERS:
        flow.run(body, env, fn.id)
    else:  # an arrow function with an expression body returns it
        flow.leaf(body, env, fn.id)
        hit = flow.tainted(body, env)
        if hit is not None:
            flow.returns.append((*hit, (body.start_point[0] + 1, "return", _snippet(body))))
    return flow


def summarize(
    spec: TaintSpec,
    language: str,
    tree: Any,
    source: bytes,
    budget: Budget,
    path: str,
    summaries: dict[str, Summary] | None = None,
    memo: dict[int, Summary] | None = None,
    skipped: list[str] | None = None,
) -> list[Summary]:
    """One summary per named function. `memo` (function start byte -> its last summary) lets a
    later round reuse the result of a function that calls nothing whose summary says anything."""
    from app.ruleengine.rules import eval_query

    def collect(queries: tuple[Any, ...]) -> list[Match]:
        return [m for q in queries for m in eval_query(q, language, tree, source, budget)]

    sinks_by_fn: dict[int, list[Match]] = {}
    for m in collect(spec.sinks):
        fn = _enclosing(m.node)
        if fn is not None:
            sinks_by_fn.setdefault(fn.id, []).append(m)
    srcs: dict[tuple[int, int], Any] = {}
    for m in collect(spec.sources):
        srcs.setdefault((m.start_byte, m.end_byte), ((m.start_line, "source", _snippet(m.node)),))
    san = {(m.start_byte, m.end_byte) for m in collect(spec.sanitizers)}

    funcs: list[Any] = []
    stack = [tree.root_node]
    while stack:
        n = stack.pop()
        budget.tick()
        if n.type in FUNC_TYPES and n.type != "lambda":
            funcs.append(n)
        stack.extend(reversed(n.named_children))

    ctx = _Ctx(source, budget, san, summaries)
    resolver = _Flow(source, budget, {}, set(), [], summaries) if summaries else None
    out: list[Summary] = []
    for fn in funcs:
        qn = _qualified_name(fn)
        body = fn.child_by_field_name("body")
        if qn is None or body is None:
            continue
        qual, in_class = qn
        params = _params(fn, in_class)
        sinks = sinks_by_fn.get(fn.id, [])
        has_return, calls, odd = _scan(fn, body, budget)
        opaque = odd or len(params) > MAX_PARAMS or any(not n or n.startswith("*") for n in params)
        prior = memo.get(fn.start_byte) if memo is not None else None
        resolves = _resolves_any(resolver, calls)
        if prior is not None and not resolves:
            out.append(prior)  # it calls nothing the table knows: nothing can have changed
            continue
        if not sinks and not has_return and not resolves:
            s = Summary(qual, path, params, {}, None, frozenset(), opaque)
            if memo is not None:
                memo[fn.start_byte] = s
            out.append(s)  # no sink, nothing returned: a call to it does nothing
            continue

        try:
            own = _analyse(ctx, fn, body, sinks, {}, srcs)
            ret_source = own.returns[0] if own.returns else None
            param_sinks: dict[int, Trace] = {}
            ret_params: set[int] = set()
            line = fn.start_point[0] + 1
            for i, name in enumerate(params[:MAX_PARAMS]):
                if not name or name.startswith("*"):
                    if name.startswith("*") and len(name) > 1:
                        name = name.lstrip("*")
                    else:
                        continue
                flow = _analyse(ctx, fn, body, sinks, {name: ((line, "param", name),)}, {})
                if flow.out:  # only this parameter is tainted here, so any hit is its own
                    param_sinks[i] = tuple(flow.out[0].trace)
                if flow.returns:
                    ret_params.add(i)
        except NestTooDeep:
            if skipped is not None:
                skipped.append(qual)
            continue
        s = Summary(qual, path, params, param_sinks, ret_source, frozenset(ret_params), opaque)
        if memo is not None:
            memo[fn.start_byte] = s
        out.append(s)
    return out


def _scan(fn: Any, body: Any, budget: Budget) -> tuple[bool, list[Any], bool]:
    """Whether a function returns a value, its call nodes (nested functions excluded), and
    whether it holds anything a summary cannot model (a nested function, `yield`)."""
    has_return = body.type not in CONTAINERS
    calls: list[Any] = []
    odd = False
    stack = [body]
    while stack:
        n = stack.pop()
        budget.tick()
        if n.type in FUNC_TYPES and n is not fn:
            odd = True
            continue
        if n.type in ("yield", "yield_expression", "await", "await_expression"):
            odd = n.type.startswith("yield") or odd
        if n.type == "return_statement":
            has_return = True
        elif n.type in CALLS:
            calls.append(n)
        stack.extend(n.named_children)
    return has_return, calls, odd


def _resolves_any(resolver: _Flow | None, calls: list[Any]) -> bool:
    """True when some call resolves to a summary (even a harmless one: a sanitizing helper
    changes what the caller's earlier, plain-propagation result said)."""
    return resolver is not None and any(resolver._callee(c) is not None for c in calls)


def local_table(items: list[Summary]) -> dict[str, Summary]:
    """Summaries by call name; a name defined more than once is left out (never guessed)."""
    counts: dict[str, int] = {}
    for s in items:
        counts[s.qual] = counts.get(s.qual, 0) + 1
    return {s.qual: s for s in items if counts[s.qual] == 1}


def summarize_file(
    spec: TaintSpec,
    language: str,
    tree: Any,
    source: bytes,
    budget: Budget,
    path: str,
    rounds: int = MAX_CALL_DEPTH,
    outer: dict[str, Summary] | None = None,
    skipped: list[str] | None = None,
) -> list[Summary]:
    """Summaries that already know about calls between the file's own functions.

    Round k+1 applies the round-k summaries, so a chain of N helpers needs N rounds: the limit
    is MAX_CALL_DEPTH. It stops early once a round changes nothing (recursion settles there)."""
    memo: dict[int, Summary] = {}
    items = summarize(spec, language, tree, source, budget, path, outer, memo, skipped)
    for _ in range(rounds - 1):
        table = {**(outer or {}), **local_table(items)}
        nxt = summarize(spec, language, tree, source, budget, path, table, memo, skipped)
        if nxt == items:
            break
        items = nxt
    return items
