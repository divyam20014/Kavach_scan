"""Intra-file taint mode: sources, sinks and sanitizers matched by patterns.

The analysis is per function (and once for the module's top level), forward, over statements in
order. A variable is tainted when it is assigned an expression that contains a source match or
another tainted variable; a sanitizer match around an expression clears it; an assignment of an
untainted expression clears the variable (a write to one key of a container does not); branches
merge by union, `try`/`except` merges the exception path, and loops run twice. Calls and operators
propagate taint from their operands to their result. A nested function starts from the variables
that were tainted where it is defined. There is no flow between files and no propagator patterns.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from dataclasses import dataclass
from typing import Any

from app.ruleengine.match import Budget, BudgetExceeded, Match

FUNC_TYPES = frozenset(
    {
        "function_definition", "lambda", "function_declaration", "function_expression", "function",
        "arrow_function", "method_definition", "generator_function_declaration",
        "generator_function",
    }
)  # fmt: skip
CONTAINERS = frozenset(
    {
        "module", "program", "block", "statement_block", "class_body", "class_definition",
        "class_declaration", "else_clause", "with_statement", "switch_body", "case_clause",
        "switch_case", "switch_default", "decorated_definition", "finally_clause",
    }
)  # fmt: skip
HANDLERS = frozenset({"except_clause", "except_group_clause", "catch_clause"})
CLASS_TYPES = frozenset({"class_definition", "class_declaration", "class"})
LOOPS = frozenset({"for_statement", "while_statement", "for_in_statement", "do_statement"})
BRANCHES = frozenset({"if_statement", "switch_statement", "match_statement"})
PATTERN_TYPES = frozenset(
    {
        "pattern_list", "tuple_pattern", "list_pattern", "array_pattern", "object_pattern",
        "expression_list", "tuple", "list",
    }
)  # fmt: skip
ASSIGN_TYPES = frozenset(
    {
        "assignment", "augmented_assignment", "named_expression", "variable_declarator",
        "assignment_expression", "augmented_assignment_expression",
    }
)  # fmt: skip
NAME_TYPES = frozenset({"identifier", "attribute", "member_expression"})
SUBSCRIPTS = frozenset({"subscript", "subscript_expression"})
CALLS = frozenset({"call", "call_expression", "new_expression"})
MAX_STEPS = 10
_WORD = re.compile(r"[A-Za-z_$][\w$]*")
_LOCAL_DEF = re.compile(
    r"(?:\bdef|\bfunction|\bclass|\bconst|\blet|\bvar)\s+([A-Za-z_$][\w$]*)|^\s*([A-Za-z_$][\w$]*)\s*=(?!=)",
    re.M,
)
MAX_NEST = 200
SNIPPET_CAP = 4000


class NestTooDeep(BudgetExceeded):
    """Code nested deeper than MAX_NEST levels; a summary pass skips just that function."""


Origin = tuple[tuple[int, str, str], ...]
Env = dict[str, Origin]


@dataclass(frozen=True)
class TaintSpec:
    sources: tuple[Any, ...]
    sinks: tuple[Any, ...]
    sanitizers: tuple[Any, ...] = ()


def _tag(steps: Any, path: str) -> tuple[Any, ...]:
    """Steps that came from a function in `path`: a fourth item names that file."""
    return tuple(s if len(s) > 3 else (*s, path) for s in steps)


def _snippet(node: Any, limit: int = SNIPPET_CAP) -> str:
    """Whitespace-collapsed text of a node. Callers mask it before cutting it short."""
    return " ".join(node.text[: limit * 2].decode("utf-8", "replace").split())[:limit]


def _union(*envs: Env) -> Env:
    merged: Env = {}
    for e in envs:
        for k, v in e.items():
            merged.setdefault(k, v)
    return merged


class _Flow:
    def __init__(
        self,
        source: bytes,
        budget: Budget,
        src_ranges: dict,
        san: set,
        sinks: list[Match],
        summaries: dict[str, Any] | None = None,
    ) -> None:
        self.summaries = summaries
        self.reported_calls: set[int] = set()
        self._locals: dict[int, set[str]] = {}
        self.source, self.budget = source, budget
        self.src, self.san = src_ranges, san
        self.sinks = sorted(sinks, key=lambda m: m.start_byte)
        self.starts = [m.start_byte for m in self.sinks]
        self.scope_of: dict[int, int] = {}
        self.reported: set[int] = set()
        self.out: list[Match] = []
        self.depth = 0
        self.nest = 0
        self.closure: dict[int, Env] = {}
        self.returns: list[Origin] = []  # taint of each `return` value seen (summary pass)

    # -- expressions -----------------------------------------------------------------------
    def tainted(self, node: Any, env: Env) -> Origin | None:
        stack = [node]
        while stack:
            n = stack.pop()
            self.budget.tick()
            rng = (n.start_byte, n.end_byte)
            if rng in self.san:
                continue
            if rng in self.src:
                return self.src[rng]
            t = n.type
            if t in FUNC_TYPES:
                continue
            if self.summaries and t in CALLS:
                callee = self._callee(n)
                if callee is not None and not callee.opaque and not self._spread(n):
                    hit = self._call_value(n, callee, env)
                    if hit is not None:
                        return hit
                    continue  # a resolved call yields only what its summary says
            if t in NAME_TYPES:
                hit = env.get(n.text.decode("utf-8", "replace"))
                if hit is not None:
                    return hit
            if t in ("attribute", "member_expression"):
                # the attribute name is not a variable; only the object can carry taint
                obj = n.child_by_field_name("object")
                if obj is not None:
                    stack.append(obj)
                continue
            if t in ("keyword_argument", "pair"):
                value = n.child_by_field_name("value")
                if value is not None:
                    stack.append(value)
                continue
            stack.extend(n.named_children)
        return None

    # -- calls to summarised functions ---------------------------------------------------
    def _callee(self, call: Any) -> Any:
        fn = call.child_by_field_name("function")
        if fn is None or self.summaries is None:
            return None
        if fn.type == "identifier":
            name = fn.text.decode("utf-8", "replace")
            return None if self._shadowed(call, name) else self.summaries.get(name)
        if fn.type in ("attribute", "member_expression"):
            obj = fn.child_by_field_name("object")
            attr = fn.child_by_field_name("attribute") or fn.child_by_field_name("property")
            if obj is None or attr is None:
                return None
            if obj.text not in (b"self", b"cls", b"this"):
                recv = obj.text.decode("utf-8", "replace")  # a module alias: `h.run(...)`
                if recv.replace(".", "").replace("_", "").replace("$", "").isalnum():
                    return self.summaries.get(f"{recv}.{attr.text.decode('utf-8', 'replace')}")
                return None
            p = call.parent
            while p is not None and p.type not in CLASS_TYPES:
                p = p.parent
            name = p.child_by_field_name("name") if p is not None else None
            if name is not None:
                key = (
                    f"{name.text.decode('utf-8', 'replace')}.{attr.text.decode('utf-8', 'replace')}"
                )
                return self.summaries.get(key)
        return None

    @staticmethod
    def _spread(call: Any) -> bool:
        args = call.child_by_field_name("arguments")
        return args is not None and any(
            c.type in ("list_splat", "dictionary_splat", "spread_element")
            for c in args.named_children
        )

    def _shadowed(self, call: Any, name: str) -> bool:
        """True when `name` is a parameter or a local definition of an enclosing function."""
        p = call.parent
        while p is not None:
            if p.type in FUNC_TYPES:
                names = self._locals.get(p.id)
                if names is None:
                    params = p.child_by_field_name("parameters") or p.child_by_field_name(
                        "parameter"
                    )
                    names = (
                        set(_WORD.findall(params.text.decode("utf-8", "replace")))
                        if params
                        else set()
                    )
                    body = p.child_by_field_name("body")
                    if body is not None and body.type in CONTAINERS:
                        text = body.text[:50000].decode("utf-8", "replace")
                        names.update(a or b for a, b in _LOCAL_DEF.findall(text))
                    self._locals[p.id] = names
                if name in names:
                    return True
            p = p.parent
        return False

    @staticmethod
    def _arguments(call: Any, params: tuple[str, ...]) -> list[tuple[int, Any]]:
        """(parameter index, argument expression) pairs; starred arguments are not mapped."""
        args = call.child_by_field_name("arguments")
        if args is None:
            return []
        first_star = next((i for i, p in enumerate(params) if p.startswith("*")), len(params))
        out: list[tuple[int, Any]] = []
        pos, spread = 0, False
        for c in args.named_children:
            if c.type == "comment":
                continue
            if c.type in ("list_splat", "dictionary_splat", "spread_element"):
                spread = True
                continue
            if c.type == "keyword_argument":
                name, value = c.child_by_field_name("name"), c.child_by_field_name("value")
                if name is not None and value is not None:
                    key = name.text.decode("utf-8", "replace")
                    if key in params and not key.startswith("*"):
                        out.append((params.index(key), value))
                continue
            if not spread and pos < first_star:
                out.append((pos, c))
            pos += 1
        return out

    def _call_value(self, call: Any, callee: Any, env: Env) -> Origin | None:
        name = _snippet(call.child_by_field_name("function") or call, 80)
        if callee.returns_source is not None:
            step = (call.start_point[0] + 1, "call", f"{name}() returns a value from a source")
            return (*_tag(callee.returns_source, callee.path), step)
        for i, expr in self._arguments(call, callee.params):
            if i in callee.returns_params:
                hit = self.tainted(expr, env)
                if hit is not None:
                    step = (
                        call.start_point[0] + 1,
                        "call",
                        f"{name}() returns its argument's value",
                    )
                    return (*hit, step)
        return None

    def _check_calls(self, node: Any, env: Env) -> None:
        stack = [node]
        while stack:
            n = stack.pop()
            self.budget.tick()
            if n.type in FUNC_TYPES and n is not node:
                continue
            if n.type in CALLS and n.id not in self.reported_calls:
                callee = self._callee(n)
                if callee is not None and callee.param_sinks:
                    for i, expr in self._arguments(n, callee.params):
                        trace = callee.param_sinks.get(i)
                        hit = self.tainted(expr, env) if trace else None
                        if hit is None:
                            continue
                        self.reported_calls.add(n.id)
                        name = _snippet(n.child_by_field_name("function") or n, 80)
                        line = n.start_point[0] + 1
                        steps = [
                            *hit,
                            (line, "call", f"passes a tainted value to {name}"),
                            *_tag(
                                trace[1:] if trace and trace[0][1] == "param" else trace,
                                callee.path,
                            ),
                        ]
                        self.out.append(
                            Match(line, n.end_point[0] + 1, n.start_byte, n.end_byte, {}, n, steps)
                        )
                        break
            stack.extend(n.named_children)

    # -- sinks -----------------------------------------------------------------------------
    def check(self, node: Any, env: Env, scope: int) -> None:
        if self.summaries:
            self._check_calls(node, env)
        i = bisect_left(self.starts, node.start_byte)
        while i < len(self.sinks) and self.sinks[i].start_byte < node.end_byte:
            m = self.sinks[i]
            i += 1
            if id(m) in self.reported or m.end_byte > node.end_byte:
                continue
            if self.scope_of.get(id(m)) != scope:
                continue
            origin = self._sink_origin(m, env)
            if origin is not None:
                self.reported.add(id(m))
                steps = list(origin) + [(m.start_line, "sink", _snippet(m.node))]
                self.out.append(
                    Match(
                        m.start_line,
                        m.end_line,
                        m.start_byte,
                        m.end_byte,
                        m.bindings,
                        m.node,
                        steps,
                    )
                )

    @staticmethod
    def _argument_region(node: Any) -> Any:
        """Where a sink carries its arguments: a call's argument list, an assignment's value."""
        if node.type in CALLS:
            return node.child_by_field_name("arguments") or node
        if node.type in ("assignment", "assignment_expression", "augmented_assignment"):
            return node.child_by_field_name("right") or node
        return node

    def _sink_origin(self, m: Match, env: Env) -> Origin | None:
        wanted = {v.encode("utf-8") for v in m.bindings.values()}
        region = self._argument_region(m.node)
        stack = [region]
        while stack:
            n = stack.pop()
            self.budget.tick()
            if not wanted or n.text in wanted:
                hit = self.tainted(n, env)
                if hit is not None:
                    return hit
                if wanted:
                    continue
            stack.extend(n.named_children)
        return None

    # -- statements ------------------------------------------------------------------------
    def keys(self, node: Any) -> list[str]:
        if node is None:
            return []
        t = node.type
        if t in NAME_TYPES:
            return [node.text.decode("utf-8", "replace")]
        if t in SUBSCRIPTS:
            return self.keys(
                node.child_by_field_name("value") or node.child_by_field_name("object")
            )
        if t in PATTERN_TYPES or t.endswith("_pattern") or t == "rest_pattern":
            out: list[str] = []
            stack = [node]
            while stack:
                n = stack.pop()
                if n.type in ("identifier", "shorthand_property_identifier_pattern"):
                    out.append(n.text.decode("utf-8", "replace"))
                else:
                    stack.extend(n.named_children)
            return out
        return []

    def assign(self, node: Any, env: Env) -> None:
        t = node.type
        if t in ("assignment", "augmented_assignment", "assignment_expression",
                 "augmented_assignment_expression"):  # fmt: skip
            target, value = node.child_by_field_name("left"), node.child_by_field_name("right")
            augmented = t.startswith("augmented")
        else:  # named_expression, variable_declarator
            target = node.child_by_field_name("name")
            value = node.child_by_field_name("value")
            augmented = False
        if value is None or target is None:
            return
        weak = augmented or target.type in SUBSCRIPTS  # a write to one key keeps the rest
        origin = self.tainted(value, env)
        for key in self.keys(target):
            if origin is not None:
                step = (node.start_point[0] + 1, "propagation", f"{key} = {_snippet(value)}")
                env[key] = (origin + (step,))[-MAX_STEPS:]
            elif not weak:
                env.pop(key, None)

    def effects(self, node: Any, env: Env) -> None:
        stack = [node]
        found: list[Any] = []
        while stack:
            n = stack.pop()
            self.budget.tick()
            if n.type in FUNC_TYPES and n is not node:
                self.closure.setdefault(n.id, dict(env))  # a callback sees what is tainted here
                continue
            if n.type in ASSIGN_TYPES:
                found.append(n)
            stack.extend(reversed(n.named_children))
        for n in found:
            self.assign(n, env)

    def leaf(self, node: Any, env: Env, scope: int) -> None:
        self.check(node, env, scope)
        self.effects(node, env)

    def run(self, node: Any, env: Env, scope: int) -> Env:
        self.nest += 1
        try:
            if self.nest > MAX_NEST:
                raise NestTooDeep(f"code nested more than {MAX_NEST} levels deep")
            return self._run(node, env, scope)
        finally:
            self.nest -= 1

    def _run(self, node: Any, env: Env, scope: int) -> Env:
        self.budget.tick()
        t = node.type
        if t in FUNC_TYPES:
            self.closure[node.id] = dict(env)  # what a closure can see where it is defined
            return env
        if t in CONTAINERS:
            for child in node.named_children:
                env = self.run(child, env, scope)
            return env
        if t == "return_statement":
            value = node.named_children[0] if node.named_children else None
            hit = None if value is None else self.tainted(value, env)
            if hit is not None:
                self.returns.append((*hit, (node.start_point[0] + 1, "return", _snippet(value))))
        if t == "try_statement":
            return self._try(node, env, scope)
        if t in BRANCHES:
            cond = node.child_by_field_name("condition") or node.child_by_field_name("value")
            if cond is not None:
                self.leaf(cond, env, scope)
            bodies = [c for c in node.named_children if cond is None or c.id != cond.id]
            has_else = any(c.type == "else_clause" for c in bodies)
            results = [self.run(b, dict(env), scope) for b in bodies]
            return _union(*results) if has_else else _union(env, *results)
        if t == "elif_clause":
            cond = node.child_by_field_name("condition")
            if cond is not None:
                self.leaf(cond, env, scope)
            for c in node.named_children:
                if cond is None or c.id != cond.id:
                    env = self.run(c, env, scope)
            return env
        if t in HANDLERS:
            for c in node.named_children:
                env = self.run(c, env, scope)
            return env
        if t in LOOPS:
            return self._loop(node, env, scope)
        self.leaf(node, env, scope)
        return env

    def _try(self, node: Any, env: Env, scope: int) -> Env:
        body = None
        handlers: list[Any] = []
        other: list[Any] = []
        for c in node.named_children:
            if c.type in HANDLERS:
                handlers.append(c)
            elif body is None and c.type in ("block", "statement_block"):
                body = c
            else:
                other.append(c)
        before = dict(env)
        after = self.run(body, dict(env), scope) if body is not None else env
        handler_in = _union(before, after)  # the exception may come before or after any statement
        results = [self.run(h, dict(handler_in), scope) for h in handlers]
        for c in other:
            if c.type == "else_clause":
                after = self.run(c, after, scope)
        merged = _union(after, *results) if handlers else after
        for c in other:
            if c.type in ("finally_clause",):
                merged = self.run(c, merged, scope)
        return merged

    def _loop(self, node: Any, env: Env, scope: int) -> Env:
        body = node.child_by_field_name("body")
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        headers = [c for c in node.named_children if body is None or c.id != body.id]
        self.depth += 1
        passes = 2 if self.depth <= 3 else 1
        try:
            start = dict(env)
            for _ in range(passes):
                for h in headers:
                    if left is not None and h.id == left.id:
                        continue
                    self.leaf(h, env, scope)
                if left is not None and right is not None:
                    origin = self.tainted(right, env)
                    for key in self.keys(left):
                        if origin is not None:
                            env[key] = origin
                        else:
                            env.pop(key, None)
                if body is not None:
                    env = self.run(body, env, scope)
            for k, v in start.items():
                env.setdefault(k, v)
            return env
        finally:
            self.depth -= 1


def _enclosing_function(node: Any) -> Any:
    p = node.parent
    while p is not None and p.type not in FUNC_TYPES:
        p = p.parent
    return p


def run(
    spec: TaintSpec,
    language: str,
    tree: Any,
    source: bytes,
    budget: Budget,
    summaries: dict[str, Any] | None = None,
) -> list[Match]:
    """Taint flows in one parsed file: one match per tainted sink, with the flow as `trace`.

    `summaries` maps a callee name (`f`, or `Class.method` for `self.method(...)`) to its
    summary; a call to one of those carries taint as the summary says. `None` keeps the analysis
    strictly within each function body."""
    from app.ruleengine.rules import eval_query

    def collect(queries: tuple[Any, ...]) -> list[Match]:
        return [m for q in queries for m in eval_query(q, language, tree, source, budget)]

    sinks = collect(spec.sinks)
    if not sinks and not (summaries and any(s.param_sinks for s in summaries.values())):
        return []
    srcs: dict[tuple[int, int], Origin] = {}
    for m in collect(spec.sources):
        srcs.setdefault((m.start_byte, m.end_byte), ((m.start_line, "source", _snippet(m.node)),))
    san = {(m.start_byte, m.end_byte) for m in collect(spec.sanitizers)}
    flow = _Flow(source, budget, srcs, san, sinks, summaries)
    scopes: dict[int, Any] = {}
    if summaries:  # a call to a summarised sink can sit in any function: run those functions
        stack = [tree.root_node]
        while stack:
            n = stack.pop()
            budget.tick()
            if n.type in CALLS:
                callee = flow._callee(n)
                if callee is not None and callee.param_sinks:
                    s = _enclosing_function(n)
                    while s is not None:
                        scopes[s.id] = s
                        s = _enclosing_function(s)
            stack.extend(n.named_children)
    for m in flow.sinks:
        s = _enclosing_function(m.node)
        flow.scope_of[id(m)] = -1 if s is None else s.id
        while s is not None:  # run the enclosing functions too, so closures see their variables
            scopes[s.id] = s
            s = _enclosing_function(s)
    flow.run(tree.root_node, {}, -1)
    for s in sorted(scopes.values(), key=lambda n: n.start_byte):  # parents before children
        body = s.child_by_field_name("body")
        if body is not None:
            flow.run(body, dict(flow.closure.get(s.id, {})), s.id)
    flow.out.sort(key=lambda m: (m.start_byte, m.end_byte))
    return flow.out
