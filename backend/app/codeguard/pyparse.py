"""Parse Python source that may be Python 2 (`print x`, `except E, e:`): older Django/Flask projects are still common in
intentionally vulnerable corpora and legacy code, and a file that fails `ast.parse` is otherwise invisible to every engine.

`parse_python` tries the source as written. Only when that fails does it rewrite the common Python 2 constructs line by line
(line numbers never change) and, as a last resort, replace each remaining unparsable line by `pass` so that the rest of the
file is still analysed. The result is a best-effort tree, never used for patching."""

from __future__ import annotations

import ast
import re

_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^(\s*)print\s*>>\s*[\w.]+\s*,?\s*(.*?),?\s*$"), r"\1print(\2)"),
    (re.compile(r"^(\s*)print\s+(?![(=])(.*?),?\s*$"), r"\1print(\2)"),
    (re.compile(r"^(\s*except\s+[^:]+?)\s*,\s*(\w+)\s*:"), r"\1 as \2:"),
    (re.compile(r"^(\s*)raise\s+([\w.]+)\s*,\s*(.+?)\s*$"), r"\1raise \2(\3)"),
    (re.compile(r"^(\s*)exec\s+(?!\()(.+?)(?:\s+in\s+.+)?\s*$"), r"\1exec(\2)"),
)
_INLINE: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"<>"), "!="),
    (re.compile(r"\b(0)([0-7]{2,})\b(?!\.)"), r"0o\2"),
    (re.compile(r"\b(\d+)[lL]\b"), r"\1"),
    (re.compile(r"\b[uU][rR](?=['\"])"), "r"),
)
MAX_REPAIRS = 40


def _py2_lines(text: str) -> list[str]:
    out = []
    for ln in text.splitlines():
        stripped = ln.lstrip()
        if not stripped.startswith("#"):
            for rx, rep in _RULES:
                new = rx.sub(rep, ln)
                if new != ln:
                    ln = new
                    break
            for rx, rep in _INLINE:
                ln = rx.sub(rep, ln)
        out.append(ln)
    return out


def parse_python(text: str, filename: str = "<unknown>") -> ast.Module:
    """`ast.parse`, falling back to a Python 2 tolerant parse. Raises SyntaxError only when nothing can be recovered."""
    try:
        return ast.parse(text, filename=filename)
    except SyntaxError as first:
        lines = _py2_lines(text)
        for _ in range(MAX_REPAIRS):
            try:
                return ast.parse("\n".join(lines) + "\n", filename=filename)
            except SyntaxError as e:
                n = (e.lineno or 0) - 1
                if not 0 <= n < len(lines):
                    break
                ind = re.match(r"\s*", lines[n]).group(0)  # type: ignore[union-attr]
                lines[n] = ind + ("if True:" if lines[n].rstrip().endswith(":") else "pass")
        raise first
