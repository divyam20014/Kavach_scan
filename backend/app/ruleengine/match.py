"""Structural matcher: find the places a compiled pattern occurs in a syntax tree.

A walk over the target tree tries to unify the pattern at every node of the pattern's root type.
Unification binds metavariables (a metavariable used twice must bind equal text) and lets an
ellipsis absorb any run of siblings. The walk is iterative and bounded by a node/step budget and a
wall-clock limit, so a hostile file or pattern cannot hang a scan.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from app.ruleengine.pattern import ELLIPSIS, ELLIPSIS_META, META, Pattern

_PUNCT = frozenset({",", "(", ")", "[", "]", "{", "}", ";", ":"})
_CLOCK_EVERY = 256


class BudgetExceeded(Exception):
    """The node, step or time budget for one file was used up."""


class TreeIndex:
    """Nodes of one parsed file grouped by type, in document order, built with one walk."""

    def __init__(self, tree: Any, budget: Budget) -> None:
        self.tree = tree
        self.by_type: dict[str, list[Any]] = {}
        stack = [tree.root_node]
        while stack:
            node = stack.pop()
            budget.tick()
            self.by_type.setdefault(node.type, []).append(node)
            stack.extend(reversed(node.children))


@dataclass
class Budget:
    max_nodes: int = 1_000_000
    max_seconds: float = 2.0
    #: shared index of the file being matched; built on first use when not supplied
    index: TreeIndex | None = None
    _used: int = field(default=0, init=False, repr=False)
    _deadline: float = field(default=0.0, init=False, repr=False)

    def start(self) -> None:
        self._used = 0
        self._deadline = time.monotonic() + self.max_seconds

    def tick(self) -> None:
        if not self._deadline:
            self.start()
        self._used += 1
        if self._used > self.max_nodes:
            raise BudgetExceeded(f"more than {self.max_nodes} nodes or steps")
        if self._used % _CLOCK_EVERY == 0 and time.monotonic() > self._deadline:
            raise BudgetExceeded(f"more than {self.max_seconds} seconds")


@dataclass
class Match:
    start_line: int
    end_line: int
    start_byte: int
    end_byte: int
    bindings: dict[str, str]
    node: Any = field(repr=False, default=None)
    #: (line, kind, description) steps of a taint flow; empty for a plain pattern match
    trace: list[tuple[int, str, str]] = field(default_factory=list)


def prepare(text: str) -> bytes:
    """Source bytes for parsing: a leading BOM is dropped, everything else is kept as UTF-8."""
    return text.removeprefix("\ufeff").encode("utf-8", "replace")


def index_for(tree: Any, budget: Budget) -> TreeIndex:
    if budget.index is None or budget.index.tree is not tree:
        budget.index = TreeIndex(tree, budget)
    return budget.index


def _string_value(node: Any) -> tuple[str, str] | None:
    """(prefix, body) of a plain string literal, so quote style does not matter."""
    if node.type != "string":
        return None
    text = node.text.decode("utf-8", "replace")
    i = 0
    while i < len(text) and text[i].isalpha():
        i += 1
    prefix, rest = text[:i].lower(), text[i:]
    for q in ('"""', "'''", '"', "'"):
        if rest.startswith(q) and rest.endswith(q) and len(rest) >= 2 * len(q):
            if "f" in prefix:
                return None  # interpolation: compare structurally
            return prefix, rest[len(q) : -len(q)]
    return None


def _norm(text: str) -> str:
    return " ".join(text.split())


def _text(node: Any, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", "replace")


def _sig(node: Any) -> list[Any]:
    return [
        c
        for c in node.children
        if c.type != "comment" and not (not c.is_named and c.type in _PUNCT)
    ]


def _name_of(node: Any, prefix: str) -> str | None:
    if node.child_count == 0:
        t = node.text.decode("utf-8", "replace")
        if t.startswith(prefix):
            return t[len(prefix) :]
    return None


def _ellipsis_name(node: Any) -> str | None:
    """ "" for a bare ellipsis, a name for `$...NAME`, None when the node is not an ellipsis."""
    if node.type == "expression_statement" and node.named_child_count == 1:
        node = node.named_children[0]
    if node.child_count:
        return None
    t = node.text.decode("utf-8", "replace")
    if t == ELLIPSIS:
        return ""
    if t.startswith(ELLIPSIS_META):
        return t[len(ELLIPSIS_META) :]
    return None


class _Unifier:
    def __init__(self, psrc: bytes, tsrc: bytes, budget: Budget) -> None:
        self.psrc, self.tsrc, self.budget = psrc, tsrc, budget

    def unify(self, p: Any, t: Any, b: dict[str, str]) -> bool:
        self.budget.tick()
        name = _name_of(p, META)
        if name is not None:
            val = _text(t, self.tsrc)
            if name in b:
                return _norm(b[name]) == _norm(val)
            b[name] = val
            return True
        if p.type != t.type:
            return False
        if p.type == "string":
            pv, tv = _string_value(p), _string_value(t)
            if pv is not None and tv is not None:
                return pv == tv
        ps, ts = _sig(p), _sig(t)
        if not ps:
            return bool(p.text == t.text)
        return self.seq(ps, ts, b)

    def seq(self, ps: list[Any], ts: list[Any], b: dict[str, str]) -> bool:
        return self._go(ps, ts, 0, 0, b)

    def _go(self, ps: list[Any], ts: list[Any], i: int, j: int, b: dict[str, str]) -> bool:
        while i < len(ps):
            p = ps[i]
            ell = _ellipsis_name(p)
            if ell is None:
                if j >= len(ts) or not self.unify(p, ts[j], b):
                    return False
                i += 1
                j += 1
                continue
            for k in range(j, len(ts) + 1):
                self.budget.tick()
                trial = dict(b)
                if ell:
                    if k > j:
                        trial[ell] = self.tsrc[ts[j].start_byte : ts[k - 1].end_byte].decode(
                            "utf-8", "replace"
                        )
                    else:
                        trial[ell] = ""
                if self._go(ps, ts, i + 1, k, trial):
                    b.clear()
                    b.update(trial)
                    return True
            return False
        return j == len(ts)


def find(pattern: Pattern, tree: Any, source: bytes, budget: Budget) -> list[Match]:
    uni = _Unifier(pattern.source, source, budget)
    out: list[Match] = []
    lits = pattern.literals[:2]
    for node in index_for(tree, budget).by_type.get(pattern.root.type, ()):
        budget.tick()
        s, e = node.start_byte, node.end_byte
        if lits and any(source.find(lit, s, e) < 0 for lit in lits):
            continue  # a spelled-out name of the pattern is not in this node, so it cannot match
        b: dict[str, str] = {}
        if uni.unify(pattern.root, node, b):
            out.append(
                Match(
                    node.start_point[0] + 1,
                    node.end_point[0] + 1,
                    node.start_byte,
                    node.end_byte,
                    b,
                    node,
                )
            )
    out.sort(key=lambda m: (m.start_byte, -m.end_byte))
    return out
