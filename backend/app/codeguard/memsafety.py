"""Use-after-free and double free in C and C++, read from the order of statements inside one function.

`free(p); ... p->len` and `free(p); ... free(p)` need no request data to be wrong, so this is a structural check rather than a
taint rule. For each function it follows the pointers released with `free`, `delete` or `delete[]`:

  * a later dereference (`p->x`, `*p`, `p[i]`), a call that receives `p`, or a second release is reported;
  * a reassignment (`p = ...`, including `p = NULL`) or a `realloc` result stored back into `p` ends the state;
  * a release inside a block that then leaves the function or loop (`return`, `break`, `continue`, `goto`, `exit`) does not
    reach the code after the block, so it is dropped when the block closes;
  * comparisons (`if (p)`, `p == NULL`) are not uses.

It does not follow aliases, ownership transfers, release through a wrapper (`destroy(p)`), or a release in one function and a
use in another (DVWS's log sink is a use-after-free of that kind and is not found). Findings are `potential`."""

from __future__ import annotations

import re

from app.codeguard.model import EngineFinding, SourceFile, TraceStep

_FREE = re.compile(r"(?<![\w.>])(?:std::)?(?:free|g_free|kfree|delete\s*\[\s*\]|delete)\s*\(?\s*(?:\(\s*\w[\w\s*]*\)\s*)?([A-Za-z_]\w*(?:(?:\.|->)\w+)*)\s*\)?\s*$")
_FUNC = re.compile(r"^[ \t]*(?!(?:if|for|while|switch|else|return|do|case|catch|namespace|struct|class|enum|union|typedef)\b)"
                   r"[A-Za-z_][\w:<>,~*&\s]*?[\s*&]+[A-Za-z_~][\w:~]*\s*\([^;{}]*\)\s*(?:const\s*)?(?:noexcept\s*)?(?:->\s*[\w:<>*&\s]+)?\{?\s*$")
_LEAVES = re.compile(r"\b(?:return|break|continue|goto|exit|abort|_exit|longjmp|throw)\b")
_CALL_OK = re.compile(r"\b(?:free|g_free|realloc|sizeof|assert|NULL|nullptr)\b")


def _statements(text: str) -> list[tuple[int, str]]:
    """Statements with their first line, split at `;`, `{` and `}` outside parentheses and strings."""
    out: list[tuple[int, str]] = []
    buf: list[str] = []
    start, line, depth, quote = 1, 1, 0, ""
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if not quote and ch == "#" and (i == 0 or text[:i].rsplit("\n", 1)[-1].strip() == ""):
            j = i
            while j < n and text[j] != "\n":
                if text[j] == "\\" and j + 1 < n and text[j + 1] == "\n":
                    j += 1
                    line += 1
                j += 1
            s = "".join(buf).strip()
            if s:
                out.append((start, s))
            buf = []
            out.append((line, "#"))  # a conditional-compilation boundary: paths on either side never run together
            i = j
            continue
        if quote:
            buf.append(ch)
            if ch == "\\":
                buf.append(nxt)
                i += 1
            elif ch == quote:
                quote = ""
        elif ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif ch == "/" and nxt == "*":
            j = text.find("*/", i + 2)
            line += text[i: j + 2 if j >= 0 else n].count("\n")
            i = (j + 2) if j >= 0 else n
            continue
        elif ch in "\"'":
            quote = ch
            buf.append(ch)
        elif ch in "([":
            depth += 1
            buf.append(ch)
        elif ch in ")]":
            depth -= 1
            buf.append(ch)
        elif ch in ";{}" and depth <= 0:
            s = "".join(buf).strip()
            if s:
                out.append((start, s))
            out.append((line, ch))
            buf, start = [], line
        elif buf or ch not in " \t\r\n":
            if not buf:
                start = line
            buf.append(ch)
        if ch == "\n":
            line += 1
        i += 1
    s = "".join(buf).strip()
    if s:
        out.append((start, s))
    return out


def _uses(stmt: str, name: str) -> bool:
    n = re.escape(name)
    if re.search(rf"(?<![\w.>]){n}\s*(?:->|\[)", stmt) or re.search(rf"(?<![\w\)\]]\s)\*\s*{n}\b(?!\s*\))", stmt) \
            or re.search(rf"(?<![\w.>]){n}\s*\.\s*\w", stmt):
        return True
    for cm in re.finditer(r"(?<![\w.>])([A-Za-z_][\w:]*)\s*\(([^;]*)\)", stmt):
        if _CALL_OK.search(cm.group(1)):
            continue
        if re.search(rf"(?<![\w.>]){n}\b(?!\s*(?:==|!=))", cm.group(2)):
            return True
    return False


def _assigned(stmt: str, name: str) -> bool:
    n = re.escape(name)
    return bool(re.match(rf"\s*(?:\w[\w\s*&:<>]*\s+)?{n}\s*=(?!=)", stmt)
                or re.match(rf"\s*(?:for|while|if)\s*\(\s*(?:\w[\w\s*&:<>]*\s+)?{n}\s*=(?!=)", stmt)
                or re.search(rf"(?<![\w.>]){n}\s*=(?!=)\s*(?:\(\s*[\w\s*]+\)\s*)?(?:m|c|re)alloc\s*\(", stmt))


def analyze(files: list[SourceFile]) -> list[EngineFinding]:
    out: list[EngineFinding] = []
    for sf in files:
        if sf.language not in ("c", "c++") or not re.search(r"\b(?:free|delete)\b", sf.text):
            continue
        stmts = _statements(sf.text)
        in_func = False
        depth = 0
        freed: dict[str, tuple[int, int, bool]] = {}  # name -> (line, block depth, left the block)
        reported: set[tuple[str, int]] = set()
        for k, (line, st) in enumerate(stmts):
            if st == "{":
                prev = stmts[k - 1][1] if k else ""
                if depth == 0 and not in_func and _FUNC.match(prev + " {") and not prev.endswith(";"):
                    in_func = True
                    freed = {}
                depth += 1
                continue
            if st == "}":
                depth -= 1
                for name, (_fl, fd, left) in list(freed.items()):
                    if depth < fd and left:
                        del freed[name]  # the release was in a branch that does not continue
                if depth <= 0:
                    in_func, depth, freed = False, 0, {}
                continue
            if st == "#":
                freed = {}
                continue
            if st == ";" or not in_func:
                continue
            if re.match(r"else\b", st):  # the other branch runs instead of the one that just closed
                freed = {nm: v for nm, v in freed.items() if v[1] <= depth}
            if _LEAVES.search(st):
                for name, (fl, fd, _) in list(freed.items()):
                    if fd >= depth:
                        freed[name] = (fl, fd, True)
            fm = _FREE.match(st)
            if fm:
                name = fm.group(1)
                if name in freed and (name, line) not in reported:
                    reported.add((name, line))
                    out.append(_finding(sf, line, st, name, freed[name][0], "CG-MEM-002", "double free"))
                freed[name] = (line, depth, False)
                continue
            for name in list(freed):
                if _assigned(st, name):
                    del freed[name]
                    continue
                if _uses(st, name) and (name, line) not in reported:
                    reported.add((name, line))
                    out.append(_finding(sf, line, st, name, freed[name][0], "CG-MEM-001", "use after free"))
    return out


def _finding(sf: SourceFile, line: int, code: str, name: str, freed_at: int, rule: str, what: str) -> EngineFinding:
    title = "Use of memory after it was freed" if rule == "CG-MEM-001" else "Memory freed twice"
    return EngineFinding(
        rule_id=rule, engine="sast", title=title, severity="high", confidence="potential",
        message=f"'{name}' is released at line {freed_at} and then reaches line {line} again ({what}).",
        path=sf.path, line=line, cwe=[416] if rule == "CG-MEM-001" else [415], owasp=["A03:2021-Injection"],
        category="memory_safety", code=code.strip()[:200],
        trace=[TraceStep(sf.path, freed_at, "source", f"'{name}' is freed here"),
               TraceStep(sf.path, line, "sink", f"'{name}' is used again" if rule == "CG-MEM-001" else f"'{name}' is freed again",
                         code.strip()[:200])],
        remediation=f"Set '{name}' to NULL (or nullptr) right after freeing it and never touch it again; prefer owning types "
                    "(std::unique_ptr, std::string, std::vector) so the compiler tracks the lifetime.",
        secure_example="free(p); p = NULL;",
        impact="Memory that has been returned to the allocator is reused for other data, so a read or write through the stale "
               "pointer (or a second free) corrupts the heap and is a common route to code execution.",
        explanation="Read from the order of statements in one function; aliases, wrappers and releases in other functions are not "
                    "followed, so a lead to verify, not proof.",
        extra={"pointer": name, "freed_at": str(freed_at)}, anchor=f"{rule}|{sf.path}|{name}|{code.strip()[:60]}")
