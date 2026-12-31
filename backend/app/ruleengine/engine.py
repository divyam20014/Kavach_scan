"""Run rule packs over source files and produce CodeGuard findings.

One Budget (steps and seconds) is made for every (rule, file) pair and a file as a whole may use at
most FILE_SECONDS of rule time; parsing has its own limit. Anything over budget is reported as
skipped, never silently dropped, and a failure in one rule or file never loses another's findings.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from app.codeguard.model import EngineFinding, SourceFile, TraceStep
from app.ruleengine import grammar
from app.ruleengine.match import Budget, BudgetExceeded, Match, TreeIndex, prepare
from app.ruleengine.rules import Rule, RuleFileError, check_fixtures, evaluate, load_pack
from app.secretscan.mask import mask_secrets

PACK_DIR = Path(__file__).parent / "rules"
MAX_FILE_BYTES = 1024 * 1024
FILE_SECONDS = 10.0
PARSE_SECONDS = 5.0
ID_PREFIX = "KV-R-"
LONG_TEXT = 8000  # mask_secrets leaves longer text alone, so such text is never shown
NAMED = {
    "function_definition", "function_declaration", "method_definition", "class_definition",
    "class_declaration", "generator_function_declaration",
}  # fmt: skip
ANONYMOUS = {"arrow_function", "function_expression", "function", "lambda", "generator_function"}


@dataclass
class RuleRunResult:
    findings: list[EngineFinding] = field(default_factory=list)
    files_analyzed: int = 0
    skipped: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@lru_cache(maxsize=1)
def _pack() -> tuple[Rule, ...]:
    rules = load_pack(PACK_DIR) if PACK_DIR.is_dir() else []
    problems = [p for r in rules for p in check_fixtures(r)]
    if problems:
        raise RuleFileError("shipped rule pack fails its own fixtures: " + "; ".join(problems[:5]))
    return tuple(rules)


def default_rules() -> list[Rule]:
    return list(_pack())


def _show(text: str, limit: int) -> str:
    """Text that is safe to display: credentials masked first, then cut to `limit`."""
    if len(text) >= LONG_TEXT:
        return "[text too long to display]"
    return mask_secrets(text, limit)


def _scope_name(node: Any) -> str:
    """Enclosing function and class names, e.g. `Shop.checkout`, or `<module>`."""
    names: list[str] = []
    p = node.parent
    while p is not None:
        if p.type in NAMED:
            name = p.child_by_field_name("name")
            names.append(name.text.decode("utf-8", "replace") if name is not None else "?")
        elif p.type in ANONYMOUS:
            owner = p.parent
            name = owner.child_by_field_name("name") if owner is not None else None
            if owner is not None and owner.type == "variable_declarator" and name is not None:
                names.append(name.text.decode("utf-8", "replace"))
            else:
                names.append("<anonymous>")
        p = p.parent
    return ".".join(reversed(names)) or "<module>"


def _finding(
    rule: Rule, path: str, lines: list[str], m: Match, matched: str, scope: str, occurrence: int
) -> EngineFinding:
    line = lines[m.start_line - 1] if 0 < m.start_line <= len(lines) else ""
    shown = (
        _show(matched, 300)
        if len(matched) < LONG_TEXT
        else "sha:" + hashlib.sha256(matched.encode("utf-8", "replace")).hexdigest()[:20]
    )
    anchor = f"{rule.id}|{scope}|{shown}" + (f"|#{occurrence}" if occurrence else "")
    trace = [TraceStep(path, ln, kind, _show(desc, 160), "") for ln, kind, desc in m.trace]
    extra = {"rule_version": "1", "rule_source": rule.source}
    if m.trace:
        extra["flow"] = "taint"
    return EngineFinding(
        rule_id=ID_PREFIX + rule.id,
        engine="rules",
        title=rule.message.strip().split(". ")[0].rstrip("."),
        message=rule.message.strip(),
        severity=rule.severity,
        confidence=rule.confidence,
        path=path,
        line=m.start_line,
        cwe=list(rule.cwe),
        owasp=list(rule.owasp),
        category=rule.category or "sast",
        code=_show(line.strip(), 200),
        trace=trace,
        remediation=rule.remediation,
        explanation=rule.message.strip(),
        extra=extra,
        anchor=anchor,
    )


def analyze(
    files: list[SourceFile],
    rules: list[Rule] | None = None,
    checkpoint: Callable[[], None] = lambda: None,
) -> RuleRunResult:
    pack = default_rules() if rules is None else rules
    res = RuleRunResult()
    reasons: dict[str, int] = {}

    def skip(path: str, reason: str) -> None:
        res.skipped.append(f"{path}: {reason}")
        reasons[reason] = reasons.get(reason, 0) + 1

    seen: set[tuple[str, str, int, str]] = set()
    for sf in files:
        language = grammar.language_for(sf.path)
        if language is None:
            continue
        todo = [r for r in pack if r.applies_to(language) and r.applies_to_path(sf.path)]
        if not todo:
            continue
        checkpoint()
        source = prepare(sf.text)
        if len(source) > MAX_FILE_BYTES:
            skip(sf.path, "file is larger than 1 MiB and was not parsed")
            continue
        try:
            tree = grammar.parse(language, source, timeout=PARSE_SECONDS)
            index = TreeIndex(tree, Budget(max_nodes=3_000_000, max_seconds=PARSE_SECONDS))
        except grammar.GrammarUnavailable as exc:
            skip(sf.path, str(exc))
            continue
        except grammar.ParseTimeout:
            skip(sf.path, f"parsing took longer than {PARSE_SECONDS:g} s")
            continue
        except BudgetExceeded:
            skip(sf.path, "syntax tree is too large to index")
            continue
        res.files_analyzed += 1
        lines = [ln.rstrip("\r") for ln in source.decode("utf-8", "replace").split("\n")]
        deadline = time.monotonic() + FILE_SECONDS
        counts: dict[tuple[str, str], int] = {}
        for rule in todo:
            if time.monotonic() > deadline:
                skip(
                    sf.path,
                    f"file time limit ({FILE_SECONDS:g} s) reached; remaining rules not run",
                )
                break
            try:
                matches = evaluate(rule, language, tree, source, Budget(index=index))
            except BudgetExceeded as exc:
                skip(sf.path, f"rule matching went over its limits ({exc})")
                continue
            except Exception as exc:  # noqa: BLE001 - one rule or file must not lose the others
                skip(sf.path, f"rule {rule.id} failed: {exc.__class__.__name__}")
                continue
            for m in matches:
                scope = _scope_name(m.node) if m.node is not None else "<module>"
                text = " ".join(
                    source[m.start_byte : m.end_byte].decode("utf-8", "replace").split()
                )
                key = (
                    rule.id + "|" + scope,
                    hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(),
                )
                n = counts.get(key, 0)
                counts[key] = n + 1
                f = _finding(rule, sf.path, lines, m, text, scope, n)
                dedupe = (f.rule_id, f.path, f.line, f.anchor)
                if dedupe not in seen:
                    seen.add(dedupe)
                    res.findings.append(f)
    for reason, n in reasons.items():
        res.warnings.append(f"{n} file/rule skip(s): {reason}")
    return res
