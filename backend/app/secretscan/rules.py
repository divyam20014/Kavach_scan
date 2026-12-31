"""Secret detection rules: a strict TOML rule format, loaded once and validated completely.

A malformed rule file is a hard error naming the rule and the field. It never yields a silently shorter
rule set, because a rule that quietly fails to load is a credential class that quietly stops being found.
"""

from __future__ import annotations

import math
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

SEVERITIES = ("critical", "high", "medium", "low")
CONFIDENCES = ("probable", "potential")
#: structural checks implemented in `validators.py`; "" means none
KNOWN_VALIDATORS = frozenset(
    {"", "github-checksum", "npm-checksum", "jwt-structure", "aws-key-id-shape"}
)
_ID = re.compile(r"[a-z0-9][a-z0-9-]*")
_ALLOWED = frozenset(
    {
        "id",
        "description",
        "regex",
        "keywords",
        "secret_group",
        "entropy",
        "path",
        "allow",
        "stop_words",
        "severity",
        "confidence",
        "validator",
        "legacy_id",
        "reference",
        "multiline",
    }
)
_REQUIRED = ("id", "description", "regex", "keywords", "reference")
DEFAULT_RULE_FILE = Path(__file__).with_name("rules.toml")


class RuleFileError(ValueError):
    """A rule file that cannot be trusted; the message names the rule and the field."""


def shannon(value: str) -> float:
    if not value:
        return 0.0
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in (value.count(ch) for ch in set(value)))


@dataclass(frozen=True)
class Rule:
    id: str
    description: str
    regex: re.Pattern[str]
    keywords: tuple[str, ...]
    reference: str
    secret_group: int = 1
    entropy: float = 0.0
    path: re.Pattern[str] | None = None
    allow: tuple[re.Pattern[str], ...] = ()
    stop_words: tuple[str, ...] = ()
    severity: str = "high"
    confidence: str = "probable"
    validator: str = ""
    legacy_id: str = ""
    #: the regex spans lines (a PEM block); it runs over the whole text instead of line by line
    multiline: bool = False

    def accepts(self, secret: str) -> bool:
        """The rule's own gates on a captured value: entropy, stop words and allow patterns."""
        if self.entropy and shannon(secret) < self.entropy:
            return False
        low = secret.lower()
        if any(w in low for w in self.stop_words):
            return False
        return not any(a.search(secret) for a in self.allow)

    def matches(self, text: str) -> list[str]:
        """Captured secret values in `text` that pass this rule's gates (no keyword prefilter here)."""
        out: list[str] = []
        for m in self.regex.finditer(text):
            value = m.group(self.secret_group)
            if value and self.accepts(value):
                out.append(value)
        return out


def _fail(rule: str, field: str, why: str) -> RuleFileError:
    return RuleFileError(f"rule {rule!r}: {field}: {why}")


def _strings(rule: str, field: str, value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise _fail(rule, field, "must be a list of strings")
    return tuple(value)


def _compile(rule: str, field: str, pattern: object) -> re.Pattern[str]:
    if not isinstance(pattern, str) or not pattern:
        raise _fail(rule, field, "must be a non-empty string")
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise _fail(rule, field, f"invalid regex ({exc})") from exc


def _build(raw: object, seen: set[str], index: int) -> Rule:
    if not isinstance(raw, dict):
        raise RuleFileError(f"rule #{index}: must be a table")
    rid = raw.get("id")
    name = rid if isinstance(rid, str) else f"#{index}"
    for key in raw:
        if key not in _ALLOWED:
            raise _fail(name, key, "unknown field")
    for key in _REQUIRED:
        if key not in raw:
            raise _fail(name, key, "is required")
    if not isinstance(rid, str) or not _ID.fullmatch(rid):
        raise _fail(name, "id", "must be lowercase letters, digits and hyphens")
    if rid in seen:
        raise _fail(rid, "id", "duplicate rule id")
    seen.add(rid)
    for key in ("description", "reference"):
        if not isinstance(raw[key], str) or not raw[key].strip():
            raise _fail(rid, key, "must be a non-empty string")
    regex = _compile(rid, "regex", raw["regex"])
    keywords = _strings(rid, "keywords", raw["keywords"])
    if not keywords:
        raise _fail(rid, "keywords", "needs at least one keyword for the prefilter")
    if any(not k or k != k.lower() for k in keywords):
        raise _fail(rid, "keywords", "must be non-empty lowercase substrings")
    group = raw.get("secret_group", 1)
    if not isinstance(group, int) or isinstance(group, bool) or not 1 <= group <= regex.groups:
        raise _fail(
            rid, "secret_group", f"must be a capture group number between 1 and {regex.groups}"
        )
    entropy = raw.get("entropy", 0.0)
    if isinstance(entropy, bool) or not isinstance(entropy, (int, float)) or not 0 <= entropy <= 8:
        raise _fail(rid, "entropy", "must be a number between 0 and 8")
    severity = raw.get("severity", "high")
    if severity not in SEVERITIES:
        raise _fail(rid, "severity", f"must be one of {', '.join(SEVERITIES)}")
    confidence = raw.get("confidence", "probable")
    if confidence not in CONFIDENCES:
        raise _fail(rid, "confidence", f"must be one of {', '.join(CONFIDENCES)}")
    validator = raw.get("validator", "")
    if validator not in KNOWN_VALIDATORS:
        raise _fail(rid, "validator", f"unknown validator {validator!r}")
    legacy = raw.get("legacy_id", "")
    if not isinstance(legacy, str):
        raise _fail(rid, "legacy_id", "must be a string")
    multiline = raw.get("multiline", False)
    if not isinstance(multiline, bool):
        raise _fail(rid, "multiline", "must be true or false")
    path = raw.get("path")
    return Rule(
        id=rid,
        description=raw["description"],
        regex=regex,
        keywords=keywords,
        reference=raw["reference"],
        secret_group=group,
        entropy=float(entropy),
        path=_compile(rid, "path", path) if path else None,
        allow=tuple(
            _compile(rid, "allow", a) for a in _strings(rid, "allow", raw.get("allow", []))
        ),
        stop_words=tuple(w.lower() for w in _strings(rid, "stop_words", raw.get("stop_words", []))),
        severity=severity,
        confidence=confidence,
        validator=validator,
        legacy_id=legacy,
        multiline=multiline,
    )


def parse_rules(text: str) -> tuple[Rule, ...]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise RuleFileError(f"rule file is not valid TOML ({exc})") from exc
    extra = set(data) - {"rules"}
    if extra:
        raise RuleFileError(f"unknown top-level key {sorted(extra)[0]!r}")
    raw_rules = data.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        raise RuleFileError("rule file defines no [[rules]]")
    seen: set[str] = set()
    return tuple(_build(raw, seen, i) for i, raw in enumerate(raw_rules, start=1))


def load_rules(path: Path | None = None) -> tuple[Rule, ...]:
    target = path or DEFAULT_RULE_FILE
    try:
        text = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuleFileError(
            f"cannot read rule file {target.name} ({exc.__class__.__name__})"
        ) from exc
    return parse_rules(text)


RULES: tuple[Rule, ...] = load_rules()
