"""Find secrets in text: keyword prefilter, per-rule gates, PEM blocks, bounded line length."""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Sequence
from dataclasses import dataclass, field, replace

from app.secretscan.decode import Budget, segments
from app.secretscan.placeholders import ENV_READ, TEST_PATH, is_placeholder
from app.secretscan.rules import RULES, Rule
from app.secretscan.validators import check

#: rule families whose value is often read from the environment on the same statement
_CONTEXT_FAMILIES = ("generic-", "client-credential-", "smtp-")
_DOTENV_PROMOTED = frozenset(
    {"generic-password", "generic-password-unquoted", "generic-signing-secret", "generic-api-key"}
)
_LOWER = {c: c + 32 for c in range(65, 91)}
MAX_DECODE_DEPTH = 2
MAX_DECODED_PER_LINE = 20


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
    #: offline structural verdict: "valid", "invalid" or "" when the rule has no validator
    validated: str = ""
    value: str = field(default="", repr=False, compare=False)


@dataclass
class ScanOutcome:
    hits: list[Hit] = field(default_factory=list)
    skipped_long_lines: int = 0
    decode_budget_exhausted: bool = False
    #: encoded runs or decoded lines that were not examined (per-line cap, over-long decoded lines)
    decode_skipped: int = 0
    #: every hit before one-per-value de-duplication; used to mask all copies of a value
    all_hits: list[Hit] = field(default_factory=list)


def _grade(rule: Rule, path: str, line_text: str, value: str) -> tuple[str, str, str] | None:
    """`(severity, confidence, verdict)` or None when the value is judged not to be a secret."""
    if is_placeholder(value):
        return None
    if rule.id.startswith(_CONTEXT_FAMILIES):
        before = line_text.split(value, 1)[0][-40:] if value in line_text else ""
        if ENV_READ.search(value) or ENV_READ.search(before):
            return None
    severity, confidence = rule.severity, rule.confidence
    verdict = ""
    if rule.validator:
        result = check(rule.validator, value)
        verdict = "" if result == "unknown" else result
        if verdict == "invalid":
            confidence = "needs_review"
        elif verdict == "valid" and confidence == "potential":
            confidence = "probable"
    if TEST_PATH.search(path):
        return ("low" if severity in ("low", "medium") else "medium", "needs_review", verdict)
    if rule.id in _DOTENV_PROMOTED and ".env" in path.lower() and confidence == "potential":
        confidence = "probable"
    return severity, confidence, verdict


def _hit(rule: Rule, grade: tuple[str, str, str], line: int, column: int, value: str) -> Hit:
    return Hit(
        rule.id, rule.legacy_id, rule.description, line, column, len(value),
        grade[0], grade[1], "", grade[2], value,
    )  # fmt: skip


def _ascii_lower(text: str) -> str:
    """Lowercase A-Z only: `str.lower` can change the length of non-ASCII text and shift offsets."""
    return text.lower() if text.isascii() else text.translate(_LOWER)


def _scan_plain(
    path: str, text: str, rules: Sequence[Rule], max_line_chars: int
) -> tuple[list[Hit], int, list[int]]:
    """Run the rules over `text`; returns (hits, overlong line count, line start offsets)."""
    low = _ascii_lower(text)
    active = [
        r
        for r in rules
        if (r.path is None or r.path.search(path)) and any(k in low for k in r.keywords)
    ]
    starts = [0]
    if not active:
        return [], 0, starts
    pos = text.find("\n")
    while pos != -1:
        starts.append(pos + 1)
        pos = text.find("\n", pos + 1)

    def line_text(index: int) -> str:
        end = starts[index + 1] - 1 if index + 1 < len(starts) else len(text)
        return text[starts[index] : end].rstrip("\r")

    hits: list[Hit] = []
    long_lines: set[int] = set()
    seen: set[tuple[str, int, int]] = set()
    for rule in active:
        if rule.multiline:
            for m in rule.regex.finditer(text):
                value = m.group(rule.secret_group)
                index = bisect_right(starts, m.start(rule.secret_group)) - 1
                column = m.start(rule.secret_group) - starts[index]
                if not value or not rule.accepts(value) or (rule.id, index, column) in seen:
                    continue
                grade = _grade(rule, path, line_text(index), value)
                if grade:
                    seen.add((rule.id, index, column))
                    hits.append(_hit(rule, grade, index + 1, column + 1, value))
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
                column = m.start(rule.secret_group)
                if (rule.id, index, column) in seen:
                    continue
                grade = _grade(rule, path, line, value)
                if grade:
                    seen.add((rule.id, index, column))
                    hits.append(_hit(rule, grade, index + 1, column + 1, value))
    # a header-only hit is redundant when the full block was found on the same line
    blocks = {h.line for h in hits if h.rule_id == "private-key-block"}
    hits = [h for h in hits if not (h.rule_id == "private-key" and h.line in blocks)]
    return hits, len(long_lines), starts


def _scan_decoded(
    path: str,
    text: str,
    rules: Sequence[Rule],
    max_line_chars: int,
    budget: Budget,
    depth: int,
    starts: list[int],
    anchor: tuple[int, int, str] | None,
    per_line: dict[int, int],
    skipped: list[int],
) -> list[Hit]:
    """Hits inside encoded runs of `text`, reported at the location of the outermost run."""
    if depth > MAX_DECODE_DEPTH:
        return []
    out: list[Hit] = []
    for offset, via, decoded in segments(text, budget):
        if anchor is None:
            index = bisect_right(starts, offset) - 1
            if per_line.get(index, 0) >= MAX_DECODED_PER_LINE:
                skipped[0] += 1
                continue
            per_line[index] = per_line.get(index, 0) + 1
            here = (index + 1, offset - starts[index] + 1, via)
        else:
            here = (anchor[0], anchor[1], f"{anchor[2]}>{via}")
        inner, long_inner, _ = _scan_plain(path, decoded, rules, max_line_chars)
        skipped[0] += long_inner
        out.extend(replace(h, line=here[0], column=here[1], via=here[2]) for h in inner)
        out.extend(
            _scan_decoded(
                path,
                decoded,
                rules,
                max_line_chars,
                budget,
                depth + 1,
                [0],
                here,
                per_line,
                skipped,
            )
        )
    return out


def scan_text(
    path: str, text: str, rules: Sequence[Rule] = RULES, *, max_line_chars: int = 4000
) -> ScanOutcome:
    text = text[1:] if text.startswith("\ufeff") else text
    hits, skipped, starts = _scan_plain(path, text, rules, max_line_chars)
    budget = Budget()
    if len(starts) == 1:  # nothing was active; line offsets are still needed for decoded runs
        pos = text.find("\n")
        while pos != -1:
            starts.append(pos + 1)
            pos = text.find("\n", pos + 1)
    decode_skipped = [0]
    hits += _scan_decoded(
        path, text, rules, max_line_chars, budget, 1, starts, None, {}, decode_skipped
    )
    unique: dict[tuple[int, str], Hit] = {}
    for (
        h
    ) in hits:  # plain hits come first, so a value found both ways is reported where it is written
        unique.setdefault((h.line, h.value), h)
    ordered = sorted(unique.values(), key=lambda h: (h.line, h.column, h.rule_id))
    return ScanOutcome(ordered, skipped, budget.exhausted, decode_skipped[0], hits)
