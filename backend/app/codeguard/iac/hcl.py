"""A small structural reader for Terraform (HCL2) files: blocks, nested blocks and attributes with line numbers.

It is NOT a full HCL parser and does not evaluate anything: no variables, locals, functions, modules, `count` or
`for_each`. Attribute values are kept as raw source text; callers decide what a value proves (a quoted literal is a
literal, `var.x` is unknown). It exists so that checks can ask "is this attribute set on this resource" instead of
matching one line of text.

Handled: `#`, `//` and `/* */` comments, quoted strings with `${...}` interpolation, heredocs, multi-line values in
(), [] and {}, blocks with labels. Anything it cannot read makes the file `ok = False` with a reason; it never raises.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

MAX_BLOCKS = 20_000
MAX_DEPTH = 24


@dataclass
class Attr:
    raw: str
    line: int

    @property
    def literal(self) -> str | None:
        """The string value when the attribute is a plain quoted string without interpolation, else None."""
        m = re.fullmatch(r'"((?:[^"\\$]|\\.|\$(?!\{))*)"', self.raw.strip())
        return m.group(1) if m else None

    @property
    def boolean(self) -> bool | None:
        v = self.raw.strip().lower()
        return True if v == "true" else False if v == "false" else None

    @property
    def is_reference(self) -> bool:
        """True when the value is computed (variable, local, resource attribute, function call, interpolation), so
        what it evaluates to is unknown here."""
        v = self.raw.strip()
        if "${" in v:
            return True
        if v.startswith('"') or v.startswith(("[", "{")) or self.boolean is not None:
            return False
        return re.fullmatch(r"-?\d+(\.\d+)?", v) is None


@dataclass
class Block:
    type: str
    labels: list[str]
    line: int
    attrs: dict[str, Attr] = field(default_factory=dict)
    children: list[Block] = field(default_factory=list)

    def child(self, type_: str) -> list[Block]:
        return [c for c in self.children if c.type == type_]

    @property
    def has_dynamic(self) -> bool:
        return any(c.type == "dynamic" for c in self.children)


@dataclass
class Module:
    blocks: list[Block] = field(default_factory=list)
    ok: bool = True
    error: str = ""


class _Reader:
    def __init__(self, text: str) -> None:
        self.s = text
        self.i = 0
        self.n = len(text)
        self.count = 0

    # -- low level ------------------------------------------------------------------------------
    def line(self, pos: int | None = None) -> int:
        return self.s.count("\n", 0, self.i if pos is None else pos) + 1

    def skip_ws(self, newlines: bool = True) -> None:
        s, n = self.s, self.n
        while self.i < n:
            c = s[self.i]
            if c in " \t\r" or (newlines and c == "\n"):
                self.i += 1
            elif c == "#" or s.startswith("//", self.i):
                while self.i < n and s[self.i] != "\n":
                    self.i += 1
            elif s.startswith("/*", self.i):
                end = s.find("*/", self.i + 2)
                self.i = n if end < 0 else end + 2
            else:
                break

    def read_string(self) -> str:
        """Consume a quoted string starting at the opening quote; returns the raw text including quotes."""
        s = self.s
        start = self.i
        self.i += 1
        depth = 0
        while self.i < self.n:
            c = s[self.i]
            if c == "\\" and depth == 0:
                self.i += 2
                continue
            if s.startswith("${", self.i) or s.startswith("%{", self.i):
                depth += 1
                self.i += 2
                continue
            if depth and c == "{":
                depth += 1
            elif depth and c == "}":
                depth -= 1
            elif c == '"' and depth == 0:
                self.i += 1
                return s[start:self.i]
            elif c == '"' and depth:
                # a nested string inside an interpolation
                self.read_string()
                continue
            elif c == "\n" and depth == 0:
                raise ValueError(f"unterminated string at line {self.line(start)}")
            self.i += 1
        raise ValueError(f"unterminated string at line {self.line(start)}")

    def read_heredoc(self) -> str:
        m = re.compile(r"<<-?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n").match(self.s, self.i)
        if not m:
            raise ValueError(f"malformed heredoc at line {self.line()}")
        tag = m.group(1)
        start = self.i
        end_re = re.compile(rf"^[ \t]*{re.escape(tag)}[ \t]*$", re.M)
        e = end_re.search(self.s, m.end())
        if not e:
            raise ValueError(f"unterminated heredoc at line {self.line(start)}")
        self.i = e.end()
        return self.s[start:self.i]

    def read_value(self) -> str:
        """Consume an attribute value up to the end of its logical line."""
        s = self.s
        start = self.i
        depth = 0
        while self.i < self.n:
            c = s[self.i]
            if c == '"':
                self.read_string()
                continue
            if s.startswith("<<", self.i) and re.compile(r"<<-?[A-Za-z_]").match(s, self.i):
                self.read_heredoc()
                continue
            if c == "#" or s.startswith("//", self.i):
                while self.i < self.n and s[self.i] != "\n":
                    self.i += 1
                continue
            if s.startswith("/*", self.i):
                end = s.find("*/", self.i + 2)
                self.i = self.n if end < 0 else end + 2
                continue
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
                if depth < 0:
                    raise ValueError(f"unbalanced bracket at line {self.line()}")
            elif c == "\n" and depth == 0:
                break
            self.i += 1
        if depth != 0:
            raise ValueError(f"unbalanced bracket in value starting at line {self.line(start)}")
        return s[start:self.i].strip()

    # -- structure ------------------------------------------------------------------------------
    def read_body(self, depth: int) -> tuple[dict[str, Attr], list[Block]]:
        if depth > MAX_DEPTH:
            raise ValueError("blocks are nested too deeply")
        attrs: dict[str, Attr] = {}
        children: list[Block] = []
        ident = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]*")
        while True:
            self.skip_ws()
            if self.i >= self.n:
                if depth:
                    raise ValueError("missing closing brace")
                return attrs, children
            if self.s[self.i] == "}":
                if not depth:
                    raise ValueError(f"unexpected '}}' at line {self.line()}")
                self.i += 1
                return attrs, children
            m = ident.match(self.s, self.i)
            if not m:
                raise ValueError(f"unexpected character {self.s[self.i]!r} at line {self.line()}")
            name = m.group(0)
            line = self.line()
            self.i = m.end()
            self.skip_ws(newlines=False)
            if self.i < self.n and self.s[self.i] in "=:" and not self.s.startswith("==", self.i):
                self.i += 1
                self.skip_ws(newlines=False)
                attrs[name] = Attr(self.read_value(), line)
                continue
            labels: list[str] = []
            while self.i < self.n:
                self.skip_ws(newlines=False)
                c = self.s[self.i]
                if c == '"':
                    labels.append(self.read_string().strip('"'))
                elif (lm := ident.match(self.s, self.i)):
                    labels.append(lm.group(0))
                    self.i = lm.end()
                else:
                    break
            self.skip_ws(newlines=False)
            if self.i < self.n and self.s[self.i] == "{":
                self.i += 1
                self.count += 1
                if self.count > MAX_BLOCKS:
                    raise ValueError("too many blocks")
                a, c2 = self.read_body(depth + 1)
                children.append(Block(name, labels, line, a, c2))
            else:
                raise ValueError(f"expected '=' or '{{' after '{name}' at line {line}")


def parse(text: str) -> Module:
    r = _Reader(text)
    try:
        _attrs, blocks = r.read_body(0)
    except (ValueError, RecursionError) as exc:
        return Module([], False, str(exc)[:200])
    return Module(blocks)
