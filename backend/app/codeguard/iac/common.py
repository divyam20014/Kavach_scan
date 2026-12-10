"""Shared helpers for the IaC analysers: finding construction, secret-name and placeholder checks, resource inventory."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from app.codeguard.iac.rules import RULES
from app.codeguard.model import EngineFinding

SECRET_NAME = re.compile(r"(?i)(pass(word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth[_-]?key)")
NOT_A_SECRET_SUFFIX = re.compile(r"(?i)(_?(file|path|name|ref|dir|enabled|arn|url|id|type|policy|length|version|field|key_?name))$")
PLACEHOLDER = re.compile(r"^\s*($|\$|\{\{|<|%\{|REPLACE|CHANGE_?ME|TODO|xxx+|\*+$|\.\.\.)", re.I)
NOT_A_VALUE = {"true", "false", "none", "null", "required", "optional"}


def looks_like_secret_literal(name: str, value: Any) -> bool:
    """A secret-looking name with a non-empty, non-placeholder literal string value."""
    if not isinstance(value, str) or not SECRET_NAME.search(name) or NOT_A_SECRET_SUFFIX.search(name):
        return False
    v = value.strip()
    return len(v) >= 3 and not PLACEHOLDER.match(v) and "${" not in v and v.lower() not in NOT_A_VALUE


@dataclass
class Resource:
    kind: str  # kubernetes | terraform | cloudformation
    type: str
    name: str
    file: str
    line: int
    findings: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "type": self.type, "name": self.name, "file": self.file, "line": self.line, "findings": self.findings}


@dataclass
class Unit:
    """Everything one analyser produced for one file."""
    path: str
    kind: str
    parsed: bool = True
    note: str = ""
    resources: list[Resource] = field(default_factory=list)
    findings: list[Any] = field(default_factory=list)


class Emitter:
    def __init__(self, path: str, lines: list[str], unit: Unit, rules: dict[str, dict[str, Any]] | None = None,
                 engine: str = "iac", kind_key: str = "iac_kind") -> None:
        self.path, self.lines, self.unit = path, lines, unit
        self.rules, self.engine, self.kind_key = rules or RULES, engine, kind_key
        self._seen: set[str] = set()

    def code_at(self, line: int) -> str:
        return self.lines[line - 1].strip()[:200] if 0 < line <= len(self.lines) else ""

    def emit(self, rule: str, line: int, resource: str, message: str, *, confidence: str = "probable", severity: str | None = None,
             redact_line: bool = False, detail: str = "", extra: dict[str, str] | None = None, res: Resource | None = None) -> None:
        r = self.rules[rule]
        key = f"{rule}|{resource}|{detail}"
        if key in self._seen:
            return
        self._seen.add(key)
        code = f"{detail or 'value'} = <redacted>" if redact_line else self.code_at(line)
        ex = {self.kind_key: self.unit.kind, "resource": resource[:160]}
        ex.update(extra or {})
        self.unit.findings.append(EngineFinding(
            rule_id=rule, engine=self.engine, title=f"{r['title']}: {resource[:80]}", message=message, severity=severity or r["severity"],
            confidence=confidence, path=self.path, line=max(1, line), cwe=list(r["cwe"]), owasp=list(r["owasp"]), category=self.engine,
            code=code, remediation=r["remediation"], impact=r["impact"],
            explanation=r.get("explanation") or ("Read from the parsed definition, not executed or planned: variables, modules, templating, "
                                                 "overlays and values set outside this repository are not evaluated, so the deployed configuration can differ."),
            extra=ex, anchor=f"{rule}|{resource}|{detail}"))
        if res is not None:
            res.findings += 1
