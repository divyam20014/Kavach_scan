"""Find secrets in text: keyword prefilter, per-rule gates, PEM blocks, bounded line length."""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Sequence
from dataclasses import dataclass, field

from app.secretscan.placeholders import ENV_READ, TEST_PATH, is_placeholder
from app.secretscan.rules import RULES, Rule

#: rule families whose value is often read from the environment on the same statement
_CONTEXT_FAMILIES = ("generic-", "client-credential-", "smtp-")
_DOTENV_PROMOTED = frozenset({"generic-password", "generic-signing-secret", "generic-api-key"})
_DOTENV = ("/.env", ".env")


@dataclass(frozen=True)
class Hit:
    """One finding. `value` stays in memory for fingerprinting and is never part of `repr`."""

    rule_id: str
    legacy_id: str
    description: str
    line: int
    column: int
    length: int
    severity: str
    confidence: str
    via: str = ""
    value: str = field(default="", repr=False, compare=False)


@dataclass
class ScanOutcome:
    hits: list[Hit] = field(default_factory=list)
    skipped_long_lines: int = 0


def _grade(rule: Rule, path: str, line_text: str, value: str) -> tuple[str, str] | None:
    if is_placeholder(value):
        return None
    if rule.id.startswith(_CONTEXT_FAMILIES):
        before = line_text.split(value, 1)[0][-40:] if value in line_text else ""
        if ENV_READ.search(value) or ENV_READ.search(before):
            return None
    severity, confidence = rule.severity, rule.confidence
    if TEST_PATH.search(path):
        return ("low" if severity in ("low", "medium") else "medium", "needs_review")
    if rule.id in _DOTENV_PROMOTED and ".env" in path.lower():
        confidence = "probable"
    if rule.id == "generic-password-unquoted":
        confidence = "probable" if ".env" in path.lower() else confidence
    return severity, confidence


def _hit(rule: Rule, grade: tuple[str, str], line: int, column: int, value: str, via: str) -> Hit:
    return Hit(
        rule.id,
        rule.legacy_id,
        rule.description,
        line,
        column,
        len(value),
        grade[0],
        grade[1],
        via,
        value,
    )


def scan_text(
    path: str, text: str, rules: Sequence[Rule] = RULES, *, max_line_chars: int = 4000
) -> ScanOutcome:
    out = ScanOutcome()
    low = text.lower()
    active = [
        r
        for r in rules
        if (r.path is None or r.path.search(path)) and any(k in low for k in r.keywords)
    ]
    if not active:
        return out
    starts = [0]
    pos = text.find("\n")
    while pos != -1:
        starts.append(pos + 1)
        pos = text.find("\n", pos + 1)

    def line_text(index: int) -> str:
        end = starts[index + 1] - 1 if index + 1 < len(starts) else len(text)
        return text[starts[index] : end].rstrip("\r")

    long_lines: set[int] = set()
    seen: set[tuple[str, int, int]] = set()
    for rule in active:
        if rule.multiline:
            for m in rule.regex.finditer(text):
                value = m.group(rule.secret_group)
                index = bisect_right(starts, m.start(rule.secret_group)) - 1
                grade = _grade(rule, path, line_text(index), value)
                if value and rule.accepts(value) and grade:
                    key = (rule.id, index, m.start(rule.secret_group) - starts[index])
                    if key not in seen:
                        seen.add(key)
                        out.hits.append(_hit(rule, grade, index + 1, key[2] + 1, value, ""))
            continue
        candidates: set[int] = set()
        for kw in rule.keywords:
            at = low.find(kw)
            while at != -1:
                candidates.add(bisect_right(starts, at) - 1)
                at = low.find(kw, at + 1)
        for index in sorted(candidates):
            line = line_text(index)
            if len(line) > max_line_chars:
                long_lines.add(index)
                continue
            for m in rule.regex.finditer(line):
                value = m.group(rule.secret_group)
                if not value or not rule.accepts(value):
                    continue
                grade = _grade(rule, path, line, value)
                column = m.start(rule.secret_group)
                if grade and (rule.id, index, column) not in seen:
                    seen.add((rule.id, index, column))
                    out.hits.append(_hit(rule, grade, index + 1, column + 1, value, ""))
    out.skipped_long_lines = len(long_lines)
    # a header-only hit is redundant when the full block was found on the same line
    blocks = {h.line for h in out.hits if h.rule_id == "private-key-block"}
    out.hits = [h for h in out.hits if not (h.rule_id == "private-key" and h.line in blocks)]
    out.hits.sort(key=lambda h: (h.line, h.column, h.rule_id))
    return out
