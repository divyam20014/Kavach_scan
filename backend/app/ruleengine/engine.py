"""Run rule packs over source files and produce CodeGuard findings.

One Budget (nodes/steps and seconds) is made for every (rule, file) pair, and a file as a whole may
use at most FILE_SECONDS; anything over budget is reported as skipped, never silently dropped.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from app.codeguard.model import EngineFinding, SourceFile, TraceStep
from app.ruleengine import grammar
from app.ruleengine.match import Budget, BudgetExceeded, Match, prepare
from app.ruleengine.rules import Rule, RuleFileError, check_fixtures, evaluate, load_pack
from app.secretscan.mask import mask_secrets

PACK_DIR = Path(__file__).parent / "rules"
MAX_FILE_BYTES = 1024 * 1024
FILE_SECONDS = 2.0
ID_PREFIX = "KV-R-"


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


def _finding(rule: Rule, path: str, lines: list[str], m: Match, source: bytes) -> EngineFinding:
    line = lines[m.start_line - 1] if 0 < m.start_line <= len(lines) else ""
    matched = " ".join(source[m.start_byte : m.end_byte].decode("utf-8", "replace").split())
    trace = [TraceStep(path, ln, kind, mask_secrets(desc, None), "") for ln, kind, desc in m.trace]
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
        code=mask_secrets(line.strip()[:200]),
        trace=trace,
        remediation=rule.remediation,
        explanation=rule.message.strip(),
        extra=extra,
        anchor=mask_secrets(f"{rule.id}|{matched[:300]}", None),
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
            tree = grammar.parse(language, source)
        except grammar.GrammarUnavailable as exc:
            skip(sf.path, str(exc))
            continue
        res.files_analyzed += 1
        lines = source.decode("utf-8", "replace").splitlines()
        deadline = time.monotonic() + FILE_SECONDS
        for rule in todo:
            if time.monotonic() > deadline:
                skip(
                    sf.path,
                    f"file time limit ({FILE_SECONDS:g} s) reached; remaining rules not run",
                )
                break
            try:
                matches = evaluate(rule, language, tree, source, Budget())
            except BudgetExceeded:
                skip(sf.path, "rule matching went over its time/size budget")
                continue
            for m in matches:
                f = _finding(rule, sf.path, lines, m, source)
                key = (f.rule_id, f.path, f.line, f.anchor)
                if key not in seen:
                    seen.add(key)
                    res.findings.append(f)
    for reason, n in reasons.items():
        res.warnings.append(f"{n} file(s): {reason}")
    return res
