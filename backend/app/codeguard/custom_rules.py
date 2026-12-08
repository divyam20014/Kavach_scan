"""Custom CodeGuard rules: validation and pure store mutations (persistence lives in storage).

A custom rule is *data*: a regex or Python-call matcher plus metadata and fixtures. It is only ever
accepted when it passes the same checks the built-in catalog must pass, plus limits that matter for
user-supplied patterns (Python's `re` has no timeout):

  * every regex compiles and has no nested/stacked-quantifier shape;
  * a regex that matches the empty string is refused (it would fire on every line);
  * the rule's own positive and negative fixtures pass through the real engine;
  * the fixtures run within a small time budget.

Mutations never rewrite history: edits append a version, rollback appends a copy of an older one,
delete appends a tombstone. Callers (the API) pass the result to `StorageRepository.update_codeguard_rules`.
"""

from __future__ import annotations

import re
import time
from datetime import UTC, datetime

from app.codeguard.rules import REDOS_SHAPE, Fixture, Rule, run_lab, validate_rule
from app.models.codeguard_rules import (
    MAX_RULES,
    MAX_VERSIONS,
    CustomRuleDefinition,
    CustomRuleStore,
    CustomRuleVersion,
)

FIXTURE_TIME_BUDGET_SECONDS = 1.0


class RuleProblems(ValueError):
    """The definition or operation was rejected; `problems` lists every reason."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


class RuleNotFound(LookupError):
    pass


def to_rule(
    defn: CustomRuleDefinition, *, enabled: bool = True, version: int = 1, saved_at: str = ""
) -> Rule:
    return Rule(
        id=defn.id,
        name=defn.name,
        description=defn.description or defn.name,
        category=defn.category,
        severity=defn.severity,
        confidence=defn.confidence,
        languages=tuple(defn.languages),
        kind=defn.kind,
        cwe=tuple(defn.cwe),
        owasp=tuple(defn.owasp),
        remediation=defn.remediation,
        fixtures=tuple(Fixture(f.filename, f.code, f.expect) for f in defn.fixtures),
        pattern=defn.pattern,
        files=defn.files,
        unless=defn.unless,
        call=defn.call,
        kw_equals=tuple(defn.kw_equals.items()),
        arg0_nonconst=defn.arg0_nonconst,
        version=version,
        author="custom",
        modified=saved_at[:10],
        enabled=enabled,
    )


def validate_definition(defn: CustomRuleDefinition) -> list[str]:
    """Every reason the definition cannot be saved; an empty list means it is acceptable."""
    problems: list[str] = []
    checked = (("pattern", defn.pattern), ("unless", defn.unless), ("call", defn.call), ("files", defn.files))
    for label, rx in checked:
        if not rx:
            continue
        if REDOS_SHAPE.search(rx):
            problems.append(
                f"{label} has a nested/stacked quantifier that risks catastrophic backtracking"
            )
            continue
        try:
            compiled = re.compile(rx)
        except re.error as exc:
            problems.append(f"{label} does not compile: {exc}")
            continue
        if label not in ("unless", "files") and compiled.search(""):
            problems.append(f"{label} matches the empty string and would fire on every line")
    if defn.kind == "regex" and not defn.pattern:
        problems.append("a regex rule needs a pattern")
    if defn.kind == "absent":
        if not defn.pattern:
            problems.append("an absent rule needs a pattern naming the control that must be present")
        if not defn.files:
            problems.append("an absent rule needs a files path pattern, otherwise it would fire on every file")
        if defn.unless:
            problems.append("an absent rule does not use an unless pattern")
    if defn.kind == "pycall":
        if not defn.call:
            problems.append("a pycall rule needs a call pattern")
        if any(lang not in ("python", "*") for lang in defn.languages):
            problems.append("a pycall rule analyses Python only; languages must be 'python'")
    if problems:
        return problems
    rule = to_rule(defn)
    problems.extend(validate_rule(rule))
    started = time.perf_counter()
    for result in run_lab((rule,)):
        problems.extend(result.failures)
    if time.perf_counter() - started > FIXTURE_TIME_BUDGET_SECONDS:
        problems.append("the rule took too long on its own fixtures; simplify the pattern")
    return problems


def live_rules(store: CustomRuleStore, *, include_disabled: bool = False) -> tuple[Rule, ...]:
    """Non-deleted rules as engine `Rule`s, with the version each will run as. By default only the
    enabled ones (what a scan runs); `include_disabled` is for browsing."""
    return tuple(
        to_rule(v.definition, enabled=v.enabled, version=v.version, saved_at=v.saved_at.isoformat())
        for v in store.live()
        if v.enabled or include_disabled
    )


def _now() -> datetime:
    return datetime.now(UTC)


def _append(
    store: CustomRuleStore,
    defn: CustomRuleDefinition,
    *,
    enabled: bool,
    operation: str,
    note: str,
    actor: str,
    deleted: bool = False,
) -> CustomRuleVersion:
    history = store.rules.setdefault(defn.id, [])
    entry = CustomRuleVersion(
        version=(history[-1].version + 1) if history else 1,
        definition=defn,
        enabled=enabled,
        deleted=deleted,
        saved_at=_now(),
        actor=actor,
        note=note,
        operation=operation,  # type: ignore[arg-type]
    )
    history.append(entry)
    del history[:-MAX_VERSIONS]  # bounded record; the audit log keeps every operation
    return entry


def _check_capacity(store: CustomRuleStore, rule_id: str) -> None:
    if store.current(rule_id) is None and len(store.live()) >= MAX_RULES:
        raise RuleProblems([f"at most {MAX_RULES} custom rules are allowed"])


def upsert(
    store: CustomRuleStore,
    defn: CustomRuleDefinition,
    *,
    enabled: bool = True,
    note: str = "",
    actor: str = "local-operator",
    operation: str | None = None,
) -> CustomRuleVersion:
    problems = validate_definition(defn)
    if problems:
        raise RuleProblems(problems)
    _check_capacity(store, defn.id)
    existing = store.current(defn.id)
    return _append(
        store,
        defn,
        enabled=enabled,
        note=note,
        actor=actor,
        operation=operation or ("update" if existing else "create"),
    )


def set_enabled(
    store: CustomRuleStore,
    rule_id: str,
    enabled: bool,
    *,
    actor: str = "local-operator",
    note: str = "",
) -> CustomRuleVersion:
    cur = store.current(rule_id)
    if cur is None:
        raise RuleNotFound(rule_id)
    return _append(
        store,
        cur.definition,
        enabled=enabled,
        note=note,
        actor=actor,
        operation="enable" if enabled else "disable",
    )


def delete(
    store: CustomRuleStore, rule_id: str, *, actor: str = "local-operator", note: str = ""
) -> CustomRuleVersion:
    cur = store.current(rule_id)
    if cur is None:
        raise RuleNotFound(rule_id)
    return _append(
        store,
        cur.definition,
        enabled=False,
        note=note,
        actor=actor,
        operation="delete",
        deleted=True,
    )


def rollback(
    store: CustomRuleStore,
    rule_id: str,
    version: int,
    *,
    actor: str = "local-operator",
    note: str = "",
) -> CustomRuleVersion:
    """Re-apply an older version as a *new* version (history is never rewritten)."""
    history = store.rules.get(rule_id)
    if not history:
        raise RuleNotFound(rule_id)
    target = next((v for v in history if v.version == version and not v.deleted), None)
    if target is None:
        raise RuleProblems(
            [
                f"version {version} of {rule_id} is not available (history keeps the last {MAX_VERSIONS})"
            ]
        )
    problems = validate_definition(
        target.definition
    )  # the engine may have changed since it was saved
    if problems:
        raise RuleProblems([f"version {version} no longer validates: {p}" for p in problems])
    _check_capacity(store, rule_id)
    return _append(
        store,
        target.definition,
        enabled=target.enabled,
        note=note or f"rollback to v{version}",
        actor=actor,
        operation="rollback",
    )


def import_rules(
    store: CustomRuleStore,
    definitions: list[CustomRuleDefinition],
    *,
    replace: bool,
    actor: str = "local-operator",
    note: str = "",
) -> list[CustomRuleVersion]:
    """All-or-nothing: every definition is validated first; one bad rule rejects the whole import."""
    ids = [d.id for d in definitions]
    problems: list[str] = []
    if len(set(ids)) != len(ids):
        problems.append("the import contains duplicate rule ids")
    for d in definitions:
        problems.extend(f"{d.id}: {p}" for p in validate_definition(d))
        if not replace and store.current(d.id) is not None:
            problems.append(f"{d.id}: already exists (import with replace to overwrite)")
    new_ids = {d.id for d in definitions if store.current(d.id) is None}
    if len(store.live()) + len(new_ids) > MAX_RULES:
        problems.append(f"the import would exceed {MAX_RULES} custom rules")
    if problems:
        raise RuleProblems(problems)
    return [
        _append(store, d, enabled=True, note=note, actor=actor, operation="import")
        for d in definitions
    ]
