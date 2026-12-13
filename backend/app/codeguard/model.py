"""Engine-level data model shared by every CodeGuard engine (independent of storage models)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "informational")
CONFIDENCES = ("confirmed", "probable", "potential", "needs_review")


@dataclass(frozen=True)
class SourceFile:
    path: str  # posix path relative to the scan root
    language: str  # python | javascript | typescript | java | csharp | php | config
    text: str
    size: int

    @property
    def lines(self) -> list[str]:
        return self.text.splitlines()


@dataclass(frozen=True)
class TraceStep:
    path: str
    line: int
    kind: str  # source | propagation | sanitizer | call | sink | note
    description: str
    code: str = ""


@dataclass
class EngineFinding:
    rule_id: str
    engine: str
    title: str
    message: str
    severity: str
    confidence: str
    path: str
    line: int
    cwe: list[int] = field(default_factory=list)
    owasp: list[str] = field(default_factory=list)
    category: str = ""
    code: str = ""  # trimmed excerpt of the flagged line (never a secret value)
    trace: list[TraceStep] = field(default_factory=list)
    remediation: str = ""
    secure_example: str = ""
    impact: str = ""
    explanation: str = ""
    extra: dict[str, str] = field(default_factory=dict)
    # discriminating token(s) used in the fingerprint (kept out of stored output)
    anchor: str = ""

    @property
    def fingerprint(self) -> str:
        """Stable across line shifts: rule + file + normalised anchor, not the line number."""
        raw = f"{self.rule_id}|{self.path}|{self.anchor or self.code.strip()}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass
class EngineStatus:
    name: str
    status: str = "completed"  # completed | failed | skipped
    findings: int = 0
    files_analyzed: int = 0
    warnings: list[str] = field(default_factory=list)
    error: str = ""
    duration_ms: int = 0


@dataclass(frozen=True)
class Endpoint:
    method: str
    path: str
    framework: str
    file: str
    line: int
    handler: str
    auth: str  # required | none-detected | public | unknown
    auth_evidence: str
    authz: str  # role-check | ownership-check | none-detected
    params: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    includes: tuple[str, ...] = ()  # script-per-URL PHP: the repository files this page pulls in (not shown in the inventory)
