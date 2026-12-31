"""Intra-file taint mode: sources, sinks and sanitizers matched by patterns.

The analysis is per function (and once for the module's top level), forward, over statements in
order. A variable is tainted when it is assigned an expression that contains a source match or
another tainted variable; a sanitizer match around an expression clears it; an assignment of an
untainted expression clears the variable; branches merge by union and loops run twice. Calls and
operators propagate taint from their operands to their result. There is no flow between functions
or files, and no propagator patterns.
"""

from __future__ import annotations

from bisect import bisect_left
from dataclasses import dataclass
from typing import Any

from app.ruleengine.match import Budget, Match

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
        "class_declaration", "else_clause", "try_statement", "except_clause", "finally_clause",
        "catch_clause", "with_statement", "switch_body", "case_clause", "decorated_definition",
    }
)  # fmt: skip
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
MAX_STEPS = 10

Origin = tuple[tuple[int, str, str], ...]


@dataclass(frozen=True)
class TaintSpec:
    sources: tuple[Any, ...]
    sinks: tuple[Any, ...]
    sanitizers: tuple[Any, ...] = ()


def _snippet(node: Any, limit: int = 60) -> str:
    return " ".join(node.text.decode("utf-8", "replace").split())[:limit]


class _Flow:
    def __init__(
        self, source: bytes, budget: Budget, src_ranges: dict, san: set, sinks: list[Match]
    ) -> None:
        self.source, self.budget = source, budget
        self.src, self.san = src_ranges, san
        self.sinks = sorted(sinks, key=lambda m: m.start_byte)
        self.starts = [m.start_byte for m in self.sinks]
        self.scope_of: dict[int, int] = {}
        self.reported: set[int] = set()
        self.out: list[Match] = []
        self.depth = 0

    # -- expressions -----------------------------------------------------------------------
    def tainted(self, node: Any, env: dict[str, Origin]) -> Origin | None:
        stack = [node]
        while stack:
            n = stack.pop()
            self.budget.tick()
            rng = (n.start_byte, n.end_byte)
            if rng in self.san:
                continue
            if rng in self.src:
                return self.src[rng]
            if n.type in FUNC_TYPES:
                continue
            if n.type in NAME_TYPES:
                hit = env.get(n.text.decode("utf-8", "replace"))
                if hit is not None:
                    return hit
            stack.extend(n.named_children)
        return None

    # -- sinks -----------------------------------------------------------------------------
    def check(self, node: Any, env: dict[str, Origin], scope: int) -> None:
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

    def _sink_origin(self, m: Match, env: dict[str, Origin]) -> Origin | None:
        wanted = {v.encode("utf-8") for v in m.bindings.values()}
        stack = list(reversed(m.node.named_children))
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
        if t in ("subscript", "subscript_expression"):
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

    def assign(self, node: Any, env: dict[str, Origin]) -> None:
        t = node.type
        if t in ("assignment", "augmented_assignment", "assignment_expression",
                 "augmented_assignment_expression"):  # fmt: skip
            target, value = node.child_by_field_name("left"), node.child_by_field_name("right")
            augmented = t.startswith("augmented")
        elif t == "named_expression":
            target, value = node.child_by_field_name("name"), node.child_by_field_name("value")
            augmented = False
        else:  # variable_declarator
            target, value = node.child_by_field_name("name"), node.child_by_field_name("value")
            augmented = False
        if value is None or target is None:
            return
        origin = self.tainted(value, env)
        for key in self.keys(target):
            if origin is not None:
                step = (node.start_point[0] + 1, "propagation", f"{key} = {_snippet(value, 40)}")
                env[key] = (origin + (step,))[-MAX_STEPS:]
            elif not augmented:
                env.pop(key, None)

    def effects(self, node: Any, env: dict[str, Origin]) -> None:
        stack = [node]
        found: list[Any] = []
        while stack:
            n = stack.pop()
            self.budget.tick()
            if n.type in FUNC_TYPES and n is not node:
                continue
            if n.type in ASSIGN_TYPES:
                found.append(n)
            stack.extend(reversed(n.named_children))
        for n in found:
            self.assign(n, env)

    def leaf(self, node: Any, env: dict[str, Origin], scope: int) -> None:
        self.check(node, env, scope)
        self.effects(node, env)

    def run(self, node: Any, env: dict[str, Origin], scope: int) -> dict[str, Origin]:
        self.budget.tick()
        t = node.type
        if t in FUNC_TYPES:
            return env
        if t in CONTAINERS:
            for child in node.named_children:
                env = self.run(child, env, scope)
            return env
        if t in BRANCHES:
            cond = node.child_by_field_name("condition") or node.child_by_field_name("value")
            if cond is not None:
                self.leaf(cond, env, scope)
            bodies = [c for c in node.named_children if cond is None or c.id != cond.id]
            has_else = any(c.type == "else_clause" for c in bodies)
            results = [self.run(b, dict(env), scope) for b in bodies]
            merged: dict[str, Origin] = {} if has_else else dict(env)
            for r in results:
                for k, v in r.items():
                    merged.setdefault(k, v)
            return merged
        if t == "elif_clause":
            cond = node.child_by_field_name("condition")
            if cond is not None:
                self.leaf(cond, env, scope)
            for c in node.named_children:
                if cond is None or c.id != cond.id:
                    env = self.run(c, env, scope)
            return env
        if t in LOOPS:
            return self._loop(node, env, scope)
        self.leaf(node, env, scope)
        return env

    def _loop(self, node: Any, env: dict[str, Origin], scope: int) -> dict[str, Origin]:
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


def _scope(node: Any) -> Any:
    p = node.parent
    while p is not None and p.type not in FUNC_TYPES:
        p = p.parent
    return p


def run(spec: TaintSpec, language: str, tree: Any, source: bytes, budget: Budget) -> list[Match]:
    """Taint flows in one parsed file: one match per tainted sink, with the flow as `trace`."""
    from app.ruleengine.rules import eval_query

    def collect(queries: tuple[Any, ...]) -> list[Match]:
        return [m for q in queries for m in eval_query(q, language, tree, source, budget)]

    sinks = collect(spec.sinks)
    if not sinks:
        return []
    srcs = {}
    for m in collect(spec.sources):
        srcs.setdefault(
            (m.start_byte, m.end_byte),
            ((m.start_line, "source", _snippet(m.node)),),
        )
    san = {(m.start_byte, m.end_byte) for m in collect(spec.sanitizers)}
    flow = _Flow(source, budget, srcs, san, sinks)
    scopes: dict[int, Any] = {}
    for m in flow.sinks:
        s = _scope(m.node)
        flow.scope_of[id(m)] = -1 if s is None else s.id
        if s is not None:
            scopes[s.id] = s
    flow.run(tree.root_node, {}, -1)
    for s in scopes.values():
        body = s.child_by_field_name("body")
        if body is not None:
            flow.run(body, {}, s.id)
    flow.out.sort(key=lambda m: (m.start_byte, m.end_byte))
    return flow.out
