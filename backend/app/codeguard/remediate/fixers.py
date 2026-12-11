"""Mechanical, single-token fixers for a few rules whose safe fix does not depend on surrounding design.

Every fixer is deliberately narrow: it changes one token on the flagged line (`False` to `True`, `load` to `safe_load`,
`true` to `false`) and refuses (with a reason) when the code does not match its precondition exactly. Anything that
needs a decision (secrets, SQL, authorization, dependencies, command execution) has no fixer here, because a patch
that merely looks plausible is worse than guidance.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable
from dataclasses import dataclass

LINE = re.compile(r"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+")  # the same line boundaries `ast` uses


@dataclass(frozen=True)
class Edit:
    line: int  # 1-based
    col: int  # character offset of the replaced text within the line
    old: str
    new: str


@dataclass(frozen=True)
class Fix:
    summary: str
    behaviour: str  # what can change at run time once the patch is applied
    edits: tuple[Edit, ...]


class Unavailable(Exception):  # noqa: N818 - control flow carrying a user-facing reason
    pass


def split_lines(text: str) -> list[str]:
    return LINE.findall(text)


def _char_col(line: str, byte_col: int) -> int:
    return len(line.encode("utf-8")[:byte_col].decode("utf-8", errors="strict"))


def _parse(text: str) -> ast.Module:
    try:
        return ast.parse(text)
    except (SyntaxError, ValueError, RecursionError) as exc:
        raise Unavailable("the file does not parse as Python, so the call cannot be located precisely") from exc


def _calls_at(tree: ast.Module, line: int) -> list[ast.Call]:
    return [n for n in ast.walk(tree) if isinstance(n, ast.Call) and n.lineno == line]


def tls_verify(text: str, lines: list[str], line: int) -> Fix:
    hits: list[tuple[ast.keyword, ast.Call]] = []
    for call in _calls_at(_parse(text), line):
        hits += [(kw, call) for kw in call.keywords if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False]
    if len(hits) != 1:
        raise Unavailable("expected exactly one `verify=False` argument on the flagged call" if not hits else "several `verify=False` arguments on that line; fix them individually")
    val = hits[0][0].value
    if val.end_lineno != val.lineno:
        raise Unavailable("the argument spans several lines")
    col = _char_col(lines[val.lineno - 1], val.col_offset)
    if lines[val.lineno - 1][col:col + 5] != "False":
        raise Unavailable("could not locate the `False` token")
    return Fix("Enable TLS certificate verification (`verify=False` becomes `verify=True`).",
               "Requests to servers whose certificate does not validate will start failing; supply the correct CA bundle (`verify='/path/ca.pem'`) if the server uses a private CA.",
               (Edit(val.lineno, col, "False", "True"),))


def yaml_safe_load(text: str, lines: list[str], line: int) -> Fix:
    hits = [c for c in _calls_at(_parse(text), line) if isinstance(c.func, ast.Attribute) and isinstance(c.func.value, ast.Name)
            and c.func.value.id == "yaml" and c.func.attr in ("load", "load_all")]
    if len(hits) != 1:
        raise Unavailable("expected exactly one yaml load call on the flagged line")
    call = hits[0]
    if len(call.args) != 1 or call.keywords:
        raise Unavailable("the call passes a Loader or extra arguments, so its intended behaviour is not clear; choose the loader deliberately")
    fn = call.func
    assert isinstance(fn, ast.Attribute)
    if fn.end_lineno is None or fn.end_col_offset is None:
        raise Unavailable("could not locate the function name")
    row = fn.end_lineno
    end = _char_col(lines[row - 1], fn.end_col_offset)
    start = end - len(fn.attr)
    if lines[row - 1][start:end] != fn.attr:
        raise Unavailable("could not locate the function name")
    return Fix(f"Use `yaml.safe_{fn.attr}` so YAML cannot construct arbitrary Python objects.",
               "Documents that relied on Python-specific tags (`!!python/...`) will now fail to load; plain data loads unchanged.",
               (Edit(row, start, fn.attr, f"safe_{fn.attr}"),))


_DEBUG = (re.compile(r"^(\s*DEBUG\s*=\s*)(True)\b"), re.compile(r"(\bapp\.run\([^)]*\bdebug\s*=\s*)(True)\b"), re.compile(r"(\bapp\.debug\s*=\s*)(True)\b"))


def debug_off(text: str, lines: list[str], line: int) -> Fix:
    body = lines[line - 1]
    matches = [m for rx in _DEBUG for m in rx.finditer(body)]
    if len(matches) != 1:
        raise Unavailable("the flagged line does not contain exactly one simple `DEBUG = True` / `debug=True`")
    m = matches[0]
    return Fix("Turn debug mode off (`True` becomes `False`).",
               "The interactive debugger and detailed error pages disappear; set the flag from the environment in development if you still need it.",
               (Edit(line, m.start(2), "True", "False"),))


_PRIV = re.compile(r"^(\s*(?:privileged|hostNetwork|hostPID|hostIPC|allowPrivilegeEscalation)\s*:\s*)(true)(\s*(?:#.*)?)$", re.IGNORECASE)


def privilege_off(text: str, lines: list[str], line: int) -> Fix:
    m = _PRIV.match(lines[line - 1].rstrip("\r\n"))
    if not m:
        raise Unavailable("only `privileged`, `hostNetwork`, `hostPID`, `hostIPC` and `allowPrivilegeEscalation` set to `true` are changed automatically; "
                          "socket mounts, `network_mode: host` and `runAsUser: 0` need a design decision")
    return Fix("Remove the elevated privilege (`true` becomes `false`).",
               "A workload that genuinely needs this privilege (node agents, some CNI/monitoring pods) will stop working; confirm before applying.",
               (Edit(line, m.start(2), m.group(2), "false"),))


FIXERS: dict[str, Callable[[str, list[str], int], Fix]] = {
    "CG-TLS-001": tls_verify,
    "CG-SAST-003": yaml_safe_load,
    "CG-CFG-001": debug_off,
    "CG-CFG-005": privilege_off,
    "CG-CFG-024": privilege_off,
}


def apply(lines: list[str], edits: tuple[Edit, ...]) -> str:
    out = list(lines)
    for e in sorted(edits, key=lambda x: (x.line, -x.col)):
        body = out[e.line - 1]
        if body[e.col:e.col + len(e.old)] != e.old:
            raise Unavailable("the file no longer matches the expected text")
        out[e.line - 1] = body[:e.col] + e.new + body[e.col + len(e.old):]
    return "".join(out)
