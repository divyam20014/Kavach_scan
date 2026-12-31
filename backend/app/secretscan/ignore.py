"""Ignore files (`.gitleaksignore`, `.kavachignore`) and inline allow markers.

Every form is narrow. A line that cannot be read precisely becomes a reported problem; it is never
interpreted as a broader ignore, because a typo must not hide secrets.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from app.secretscan.aliases import REPORTED_AS
from app.secretscan.rules import RULES

MAX_IGNORE_BYTES = 1_000_000
_COMMIT = re.compile(r"[0-9a-fA-F]{7,64}")
_INLINE = ("kavach:allow", "gitleaks:allow")


#: every name an entry may use for a rule: shared id, CodeGuard id, `KV-` form, repository-scan name
KNOWN_RULE_IDS = frozenset(
    {r.id for r in RULES}
    | {r.legacy_id for r in RULES if r.legacy_id}
    | {f"KV-{r.id}" for r in RULES}
    | set(REPORTED_AS.values())
)


def inline_allowed(line_text: str) -> bool:
    """True when the source line itself carries an allow marker."""
    return any(marker in line_text for marker in _INLINE)


def _normal(path: str) -> str:
    path = path.strip().replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path


def _glob(pattern: str) -> re.Pattern[str] | None:
    if not re.search(r"[^*/.?]", pattern):
        return None  # only wildcards: that would mean "ignore everything"
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            out += ".*"
            i += 2
        elif pattern[i] == "*":
            out += "[^/]*"
            i += 1
        elif pattern[i] == "?":
            out += "[^/]"
            i += 1
        else:
            out += re.escape(pattern[i])
            i += 1
    return re.compile(out)


@dataclass(frozen=True)
class _Entry:
    path: str
    rule: str = ""  # "" = every rule (whole-file entry, .kavachignore only)
    line: int = 0  # 0 = every line
    commit: str = ""


@dataclass
class IgnoreSet:
    entries: list[_Entry] = field(default_factory=list)
    globs: list[re.Pattern[str]] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @classmethod
    def load(cls, root: Path) -> IgnoreSet:
        out = cls()
        for name, extended in ((".gitleaksignore", False), (".kavachignore", True)):
            out._read(root / name, name, extended)
        return out

    def _read(self, file: Path, name: str, extended: bool) -> None:
        try:
            if not file.is_file():
                return
            if file.stat().st_size > MAX_IGNORE_BYTES:
                self.problems.append(f"{name}: too large to read (limit {MAX_IGNORE_BYTES} bytes)")
                return
            text = file.read_text(encoding="utf-8-sig", errors="replace")
        except OSError as exc:
            self.problems.append(f"{name}: unreadable ({exc.__class__.__name__})")
            return
        for number, raw in enumerate(text.splitlines(), start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            why = self._add(line, extended)
            if why:
                self.problems.append(f"{name}:{number}: {why}")

    def _add(self, line: str, extended: bool) -> str:
        parts = line.split(":")
        if len(parts) == 1:
            glob = _glob(_normal(line)) if extended else None
            if glob is None:
                return "not a valid entry"
            self.globs.append(glob)
            return ""
        commit = ""
        if len(parts) == 4:
            commit = parts.pop(0)
            if not _COMMIT.fullmatch(commit):
                return "commit is not a hex id"
        if len(parts) == 2 and extended:
            path, rule = parts
            line_no = 0
        elif len(parts) == 3:
            path, rule, number = parts
            if not number.isdigit() or int(number) < 1:
                return "line must be a positive number"
            line_no = int(number)
        else:
            return "expected path:rule-id:line"
        path = _normal(path)
        if not path or "*" in path or not rule.strip() or "*" in rule:
            return "needs an exact path and rule id"
        if rule.strip() not in KNOWN_RULE_IDS:
            return f"unknown rule id {rule.strip()!r}"
        self.entries.append(_Entry(path, rule.strip(), line_no, commit.lower()))
        return ""

    def suppresses(
        self,
        path: str,
        rule_id: str,
        line: int,
        commit: str = "",
        legacy_id: str = "",
        aliases: tuple[str, ...] = (),
    ) -> bool:
        norm = _normal(path)
        if any(g.fullmatch(norm) for g in self.globs):
            return True
        ids = {rule_id, legacy_id, *aliases} - {""}
        for e in self.entries:
            if e.path != norm or e.rule not in ids:
                continue
            if e.line and e.line != line:
                continue
            if e.commit:
                if commit and commit.lower().startswith(e.commit):
                    return True
                continue
            if e.line == 0 or not commit:
                return True
        return False
