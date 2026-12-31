"""Compile a pattern written as code into a syntax tree the matcher can walk.

Metavariables (`$X`) and ellipses (`...`, `$...ARGS`) are rewritten to ordinary identifiers before
parsing, so the pattern is parsed by the same grammar as the code it will be matched against.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from app.ruleengine import grammar

META = "__kv_m_"
ELLIPSIS_META = "__kv_e_"
ELLIPSIS = "__kv_ellipsis__"

_NAME = r"[A-Z_][A-Z0-9_]*"
_RE_ELLIPSIS_META = re.compile(r"\$\.\.\.(" + _NAME + ")")
_RE_META = re.compile(r"\$(" + _NAME + ")")
_RE_ELLIPSIS = re.compile(r"\.\.\.(?![\w$.])")


class PatternError(ValueError):
    """The pattern text is not valid code in the target language."""


@dataclass(frozen=True)
class Pattern:
    language: str
    text: str
    root: Any  # tree-sitter Node
    source: bytes
    metavariables: frozenset[str]
    #: identifier texts the pattern spells out, longest first; a target without them cannot match
    literals: tuple[bytes, ...] = ()
    _tree: Any = None  # keeps the tree alive for the nodes above


def _rewrite(text: str) -> str:
    text = _RE_ELLIPSIS_META.sub(lambda m: ELLIPSIS_META + m.group(1), text)
    text = _RE_META.sub(lambda m: META + m.group(1), text)
    return _RE_ELLIPSIS.sub(ELLIPSIS, text)


def _has_error(node: Any) -> bool:
    stack = [node]
    while stack:
        n = stack.pop()
        if n.type == "ERROR" or n.is_missing:
            return True
        stack.extend(n.children)
    return False


_LITERAL_TYPES = frozenset(
    {"identifier", "property_identifier", "shorthand_property_identifier", "type_identifier"}
)


def _literals(root: Any) -> tuple[bytes, ...]:
    found: set[bytes] = set()
    stack = [root]
    while stack:
        n = stack.pop()
        if n.child_count == 0:
            if n.type in _LITERAL_TYPES and not n.text.startswith(b"__kv_") and len(n.text) >= 2:
                found.add(n.text)
        else:
            stack.extend(n.children)
    return tuple(sorted(found, key=lambda b: (-len(b), b)))


def compile_pattern(language: str, text: str) -> Pattern:
    if not text.strip():
        raise PatternError("empty pattern")
    source = _rewrite(text.strip("\n")).encode("utf-8")
    try:
        tree = grammar.parse(language, source)
    except grammar.GrammarUnavailable as exc:
        raise PatternError(str(exc)) from exc
    top = tree.root_node
    if _has_error(top):
        raise PatternError(f"pattern does not parse as {language}: {text.strip()[:80]!r}")
    kids = [c for c in top.children if c.type != "comment"]
    if len(kids) != 1:
        raise PatternError("a pattern must be exactly one statement or expression")
    node = kids[0]
    while node.type == "expression_statement" and node.named_child_count == 1:
        inner = node.named_children[0]
        if inner.type == "identifier" and inner.text.decode("utf-8", "replace") == ELLIPSIS:
            break
        node = inner
    if node.type == "parenthesized_expression" and node.named_child_count == 1:
        # `({...})` is how an object literal is written as a pattern in JavaScript; the
        # parentheses only disambiguate it from a block and are not part of the match
        node = node.named_children[0]
    names = frozenset(m.group(1) for m in re.finditer(META + "(" + _NAME + ")", source.decode()))
    return Pattern(language, text, node, source, names, _literals(node), tree)
