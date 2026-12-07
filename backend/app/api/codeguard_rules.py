"""CodeGuard custom rules API: save, enable, delete, rollback, import and export, all audited.

Rules are data (a regex or Python-call matcher plus fixtures). Every save is validated through the
same checks as the built-in catalog, including running the rule's own fixtures through the engine,
so a rule that does not behave as its fixtures claim is never stored or run.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Query
from pydantic import Field

from app.api.deps import Repository
from app.codeguard import custom_rules as cr
from app.core.errors import ErrorDetail, NotFoundError, ValidationFailedError
from app.models.audit import AuditAction
from app.models.codeguard_rules import (
    CUSTOM_ID_PATTERN,
    MAX_RULES,
    CustomRuleDefinition,
    CustomRuleStore,
    CustomRuleVersion,
)
from app.models.common import StrictModel

router = APIRouter(prefix="/api/codeguard/custom-rules", tags=["codeguard"])

EXPORT_FORMAT = "kavach-codeguard-rules/1"
Note = Annotated[str, Field(max_length=300)]
RuleId = Annotated[str, Field(pattern=CUSTOM_ID_PATTERN)]


def _problems(exc: cr.RuleProblems) -> ValidationFailedError:
    return ValidationFailedError(
        "The rule was not saved: " + "; ".join(exc.problems[:5]),
        details=[ErrorDetail(message=p) for p in exc.problems[:50]],
    )


def _summary(v: CustomRuleVersion) -> dict[str, Any]:
    d = v.definition
    return {
        "id": d.id,
        "name": d.name,
        "category": d.category,
        "severity": d.severity,
        "kind": d.kind,
        "version": v.version,
        "enabled": v.enabled,
        "saved_at": v.saved_at,
        "actor": v.actor,
        "note": v.note,
    }


def _history(store: CustomRuleStore, rule_id: str) -> list[CustomRuleVersion]:
    h = store.rules.get(rule_id)
    if not h:
        raise NotFoundError("Custom rule not found")
    return h


def _apply(
    repo: Repository,
    op: str,
    rule_id: str | None,
    expected_revision: int | None,
    mutate: Any,
) -> tuple[CustomRuleStore, list[CustomRuleVersion]]:
    """Run a store mutation under the storage lock, audit it, and translate rule errors."""
    entries: list[CustomRuleVersion] = []

    def run(store: CustomRuleStore) -> CustomRuleStore:
        result = mutate(store)
        entries.extend(result if isinstance(result, list) else [result])
        return store

    try:
        updated = repo.update_codeguard_rules(run, expected_revision=expected_revision)
    except cr.RuleProblems as exc:
        repo.audit.record(
            AuditAction.CODEGUARD_RULE_CHANGED,
            target_ids=[rule_id] if rule_id else [],
            outcome="failure",
            metadata={"operation": op, "problems": exc.problems[:10]},
        )
        raise _problems(exc) from exc
    except cr.RuleNotFound as exc:
        raise NotFoundError("Custom rule not found") from exc
    for e in entries:
        repo.audit.record(
            AuditAction.CODEGUARD_RULE_CHANGED,
            target_ids=[e.definition.id],
            metadata={
                "operation": e.operation,
                "version": e.version,
                "enabled": e.enabled,
                "revision": updated.revision,
                "note": e.note,
            },
        )
    return updated, entries


@router.get("")
def list_custom_rules(repo: Repository) -> dict[str, Any]:
    store = repo.get_codeguard_rules()
    return {
        "revision": store.revision,
        "limit": MAX_RULES,
        "items": [_summary(v) for v in store.live()],
    }


@router.get("/export")
def export_custom_rules(repo: Repository) -> dict[str, Any]:
    store = repo.get_codeguard_rules()
    return {
        "format": EXPORT_FORMAT,
        "revision": store.revision,
        "rules": [v.definition.model_dump(mode="json") for v in store.live()],
    }


class ValidateBody(StrictModel):
    definition: CustomRuleDefinition


@router.post("/validate")
def validate_custom_rule(body: ValidateBody) -> dict[str, Any]:
    """Dry run: report every problem without saving anything."""
    problems = cr.validate_definition(body.definition)
    return {"valid": not problems, "problems": problems}


class ImportBody(StrictModel):
    format: str = EXPORT_FORMAT
    rules: list[CustomRuleDefinition] = Field(min_length=1, max_length=MAX_RULES)
    replace: bool = False
    note: Note = ""
    expected_revision: int | None = None


@router.post("/import")
def import_custom_rules(body: ImportBody, repo: Repository) -> dict[str, Any]:
    if body.format != EXPORT_FORMAT:
        raise ValidationFailedError(
            f"Unsupported rule file format {body.format!r}; expected {EXPORT_FORMAT}"
        )
    updated, entries = _apply(
        repo,
        "import",
        None,
        body.expected_revision,
        lambda s: cr.import_rules(s, body.rules, replace=body.replace, note=body.note),
    )
    return {"revision": updated.revision, "imported": [_summary(e) for e in entries]}


@router.get("/{rule_id}")
def get_custom_rule(rule_id: RuleId, repo: Repository) -> dict[str, Any]:
    store = repo.get_codeguard_rules()
    history = _history(store, rule_id)
    cur = store.current(rule_id)
    return {
        "revision": store.revision,
        "deleted": cur is None,
        "current": None
        if cur is None
        else {**_summary(cur), "definition": cur.definition.model_dump(mode="json")},
        "history": [
            {
                "version": v.version,
                "operation": v.operation,
                "enabled": v.enabled,
                "deleted": v.deleted,
                "saved_at": v.saved_at,
                "actor": v.actor,
                "note": v.note,
            }
            for v in reversed(history)
        ],
    }


class UpsertBody(StrictModel):
    definition: CustomRuleDefinition
    enabled: bool = True
    note: Note = ""
    expected_revision: int | None = None


@router.put("/{rule_id}")
def save_custom_rule(rule_id: RuleId, body: UpsertBody, repo: Repository) -> dict[str, Any]:
    if body.definition.id != rule_id:
        raise ValidationFailedError("The rule id in the body must match the id in the URL")
    updated, entries = _apply(
        repo,
        "save",
        rule_id,
        body.expected_revision,
        lambda s: cr.upsert(s, body.definition, enabled=body.enabled, note=body.note),
    )
    return {"revision": updated.revision, **_summary(entries[0])}


class EnabledBody(StrictModel):
    enabled: bool
    note: Note = ""
    expected_revision: int | None = None


@router.post("/{rule_id}/enabled")
def set_custom_rule_enabled(rule_id: RuleId, body: EnabledBody, repo: Repository) -> dict[str, Any]:
    updated, entries = _apply(
        repo,
        "enable" if body.enabled else "disable",
        rule_id,
        body.expected_revision,
        lambda s: cr.set_enabled(s, rule_id, body.enabled, note=body.note),
    )
    return {"revision": updated.revision, **_summary(entries[0])}


class RollbackBody(StrictModel):
    version: Annotated[int, Field(ge=1)]
    note: Note = ""
    expected_revision: int | None = None


@router.post("/{rule_id}/rollback")
def rollback_custom_rule(rule_id: RuleId, body: RollbackBody, repo: Repository) -> dict[str, Any]:
    updated, entries = _apply(
        repo,
        "rollback",
        rule_id,
        body.expected_revision,
        lambda s: cr.rollback(s, rule_id, body.version, note=body.note),
    )
    return {"revision": updated.revision, **_summary(entries[0])}


@router.delete("/{rule_id}")
def delete_custom_rule(
    rule_id: RuleId,
    repo: Repository,
    note: Annotated[str, Query(max_length=300)] = "",
    expected_revision: Annotated[int | None, Query(ge=0)] = None,
) -> dict[str, Any]:
    updated, _ = _apply(
        repo,
        "delete",
        rule_id,
        expected_revision,
        lambda s: cr.delete(s, rule_id, note=note),
    )
    return {"revision": updated.revision, "deleted": rule_id}
