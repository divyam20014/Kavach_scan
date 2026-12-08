"""Persisted CodeGuard custom rules: data only, versioned, never code.

A rule's history is append-only: an edit appends a version, a rollback appends a copy of an older
version, a delete appends a tombstone. Nothing is rewritten, so the audit trail and each past scan's
"which rule versions ran" record stay truthful.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field

from app.models.common import StrictModel, UtcDatetime

MAX_RULES = 100
MAX_VERSIONS = 20
MAX_PATTERN = 600
CUSTOM_ID_PATTERN = r"^CG-CUS-\d{3}$"


class CustomRuleFixture(StrictModel):
    filename: Annotated[str, Field(min_length=1, max_length=120, pattern=r"^[\w./\- ]+$")]
    code: Annotated[str, Field(max_length=2000)]
    expect: bool


class CustomRuleDefinition(StrictModel):
    id: Annotated[str, Field(pattern=CUSTOM_ID_PATTERN)]
    name: Annotated[str, Field(min_length=1, max_length=120)]
    description: Annotated[str, Field(max_length=1000)] = ""
    category: Literal[
        "injection",
        "cryptography",
        "deserialization",
        "xss",
        "file_security",
        "information_disclosure",
        "authentication",
        "authorization",
        "api_security",
        "configuration",
    ] = "injection"
    severity: Literal["critical", "high", "medium", "low", "informational"] = "medium"
    confidence: Literal["probable", "potential", "needs_review"] = "potential"
    languages: list[Annotated[str, Field(max_length=20)]] = Field(
        default_factory=lambda: ["*"], min_length=1, max_length=10
    )
    kind: Literal["regex", "pycall", "absent"] = "regex"
    pattern: Annotated[str, Field(max_length=MAX_PATTERN)] = ""
    files: Annotated[str, Field(max_length=MAX_PATTERN)] = ""  # path regex (absent rules)
    unless: Annotated[str, Field(max_length=MAX_PATTERN)] = ""
    call: Annotated[str, Field(max_length=200)] = ""
    kw_equals: dict[str, str] = Field(default_factory=dict, max_length=5)
    arg0_nonconst: bool = False
    cwe: list[Annotated[int, Field(ge=1, le=100000)]] = Field(min_length=1, max_length=5)
    owasp: list[Annotated[str, Field(min_length=1, max_length=60)]] = Field(
        min_length=1, max_length=3
    )
    remediation: Annotated[str, Field(min_length=1, max_length=1000)]
    fixtures: list[CustomRuleFixture] = Field(min_length=2, max_length=6)


class CustomRuleVersion(StrictModel):
    version: Annotated[int, Field(ge=1)]
    definition: CustomRuleDefinition
    enabled: bool = True
    deleted: bool = False
    saved_at: UtcDatetime
    actor: Annotated[str, Field(max_length=100)] = "local-operator"
    note: Annotated[str, Field(max_length=300)] = ""
    operation: Literal["create", "update", "enable", "disable", "rollback", "delete", "import"] = (
        "update"
    )


class CustomRuleStore(StrictModel):
    schema_version: Literal[1] = 1
    revision: Annotated[int, Field(ge=0)] = 0
    rules: dict[str, list[CustomRuleVersion]] = Field(
        default_factory=dict, max_length=MAX_RULES * 2
    )

    def current(self, rule_id: str) -> CustomRuleVersion | None:
        """The latest non-deleted version, or None when the rule does not exist or was deleted."""
        history = self.rules.get(rule_id)
        if not history or history[-1].deleted:
            return None
        return history[-1]

    def live(self) -> list[CustomRuleVersion]:
        return [v for rid in sorted(self.rules) if (v := self.current(rid)) is not None]
