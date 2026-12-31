"""CodeGuard API: engine catalog, rule browsing, Rule Testing Lab, safe ad-hoc rule test, scan comparison.

Rules are data only. The ad-hoc tester accepts a *definition* (regex / AST-call matcher), never code,
and bounds pattern complexity and snippet size before running anything.
"""

from __future__ import annotations

import json
import re
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query
from pydantic import Field, field_validator

from app.api.deps import Repository
from app.codeguard import ENGINE_VERSION, engine
from app.codeguard.custom_rules import live_rules
from app.codeguard.rules import (
    CATALOG_VERSION,
    REDOS_SHAPE,
    RULES,
    RULES_BY_ID,
    Fixture,
    Rule,
    run_lab,
    scan_snippet,
    validate_rule,
)
from app.core.errors import NotFoundError, ValidationFailedError
from app.models.common import StrictModel
from app.storage.errors import RecordNotFoundError

router = APIRouter(prefix="/api", tags=["codeguard"])

MAX_SNIPPET = 20_000
MAX_PATTERN = 600


def _rule_view(r: Rule, *, detail: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": r.id, "name": r.name, "description": r.description, "category": r.category, "severity": r.severity,
        "confidence": r.confidence, "languages": list(r.languages), "frameworks": list(r.frameworks), "kind": r.kind,
        "cwe": [f"CWE-{c}" for c in r.cwe], "owasp": list(r.owasp), "remediation": r.remediation, "version": r.version,
        "author": r.author, "modified": r.modified, "enabled": r.enabled,
        "fixtures": {"positive": sum(1 for f in r.fixtures if f.expect), "negative": sum(1 for f in r.fixtures if not f.expect)},
        "engine": engine.RULE_ENGINE.get(r.category, ""),
        "source": "builtin" if r.id in RULES_BY_ID else "custom",
    }
    if detail:
        out["detection"] = {"pattern": r.pattern, "unless": r.unless, "require_file": r.require_file, "unless_file": r.unless_file,
                            "files": r.files, "call": r.call, "kw_equals": [list(x) for x in r.kw_equals],
                            "kw_missing_or_false": list(r.kw_missing_or_false), "arg0_nonconst": r.arg0_nonconst}
        out["fixture_cases"] = [{"filename": f.filename, "code": f.code, "expect": f.expect} for f in r.fixtures]
        out["secure_example"] = r.secure_example
    return out


def _custom_rules(repo: Repository) -> tuple[Rule, ...]:
    """Live custom rules for browsing/lab. An unreadable store is an error, not an empty list."""
    return live_rules(repo.get_codeguard_rules(), include_disabled=True)


class EngineInfo(StrictModel):
    name: str
    description: str


@router.get("/codeguard/engines")
def list_engines() -> dict[str, Any]:
    taint_rules = [
        {"id": "CG-PY-*", "description": "Python AST taint rules (13 vulnerability classes)", "classes": sorted(
            __import__("app.codeguard.taint_python", fromlist=["VULN_CLASSES"]).VULN_CLASSES)},
    ]
    return {"engine_version": ENGINE_VERSION, "rule_catalog": CATALOG_VERSION,
            "engines": [{"name": n, "description": engine.ENGINE_DESCRIPTIONS[n]} for n in engine.ALL_ENGINES],
            "rule_count": len(RULES), "taint_rule_families": taint_rules, "limitations": engine.LIMITATIONS}


@router.get("/codeguard/rules")
def list_rules(
    repo: Repository,
    q: Annotated[str, Query(max_length=100)] = "",
    category: Annotated[str, Query(max_length=40)] = "",
    language: Annotated[str, Query(max_length=20)] = "",
    severity: Annotated[str, Query(max_length=20)] = "",
) -> dict[str, Any]:
    items = []
    for r in (*RULES, *_custom_rules(repo)):
        if category and r.category != category:
            continue
        if language and language not in r.languages and "*" not in r.languages:
            continue
        if severity and r.severity != severity:
            continue
        if q and q.lower() not in f"{r.id} {r.name} {r.description}".lower():
            continue
        items.append(_rule_view(r))
    return {"catalog_version": CATALOG_VERSION, "total": len(items), "items": items}


@router.get("/codeguard/rules/{rule_id}")
def get_rule(rule_id: str, repo: Repository) -> dict[str, Any]:
    r = RULES_BY_ID.get(rule_id) or next((c for c in _custom_rules(repo) if c.id == rule_id), None)
    if r is None:
        raise NotFoundError("Rule not found")
    return _rule_view(r, detail=True)


class LabRequest(StrictModel):
    rule_id: Annotated[str, Field(max_length=40)] | None = None


@router.post("/codeguard/rules/lab")
def run_rule_lab(body: LabRequest, repo: Repository) -> dict[str, Any]:
    rules = (*RULES, *_custom_rules(repo))
    if body.rule_id:
        r = next((c for c in rules if c.id == body.rule_id), None)
        if r is None:
            raise NotFoundError("Rule not found")
        rules = (r,)
    results = run_lab(rules)
    return {"passed": all(x.passed for x in results), "total": len(results),
            "failed": [x.rule_id for x in results if not x.passed],
            "results": [{"rule_id": x.rule_id, "passed": x.passed, "fixtures": x.fixtures, "failures": x.failures} for x in results]}


class RuleDefinition(StrictModel):
    id: Annotated[str, Field(pattern=r"^CG-[A-Z0-9]{2,10}-\d{3}$")] = "CG-TEST-001"
    name: Annotated[str, Field(min_length=1, max_length=120)] = "ad-hoc rule"
    kind: Literal["regex", "pycall", "absent"] = "regex"
    pattern: Annotated[str, Field(max_length=MAX_PATTERN)] = ""
    files: Annotated[str, Field(max_length=MAX_PATTERN)] = ""
    unless: Annotated[str, Field(max_length=MAX_PATTERN)] = ""
    call: Annotated[str, Field(max_length=200)] = ""
    kw_equals: dict[str, str] = Field(default_factory=dict, max_length=5)
    arg0_nonconst: bool = False
    severity: Literal["critical", "high", "medium", "low", "informational"] = "medium"
    confidence: Literal["probable", "potential", "needs_review"] = "potential"
    languages: list[Annotated[str, Field(max_length=20)]] = Field(default_factory=lambda: ["*"], max_length=8)
    cwe: list[Annotated[int, Field(ge=1, le=100000)]] = Field(default_factory=lambda: [1], max_length=5)
    owasp: list[Annotated[str, Field(max_length=60)]] = Field(default_factory=lambda: ["A00:2021-Unclassified"], max_length=3)
    remediation: Annotated[str, Field(max_length=1000)] = "n/a"


class RuleTestRequest(StrictModel):
    rule: RuleDefinition
    filename: Annotated[str, Field(min_length=1, max_length=120, pattern=r"^[\w./\- ]+$")]
    code: Annotated[str, Field(max_length=MAX_SNIPPET)]

    @field_validator("filename")
    @classmethod
    def _no_traversal(cls, v: str) -> str:
        if v.startswith("/") or ".." in v:
            raise ValueError("filename must be a plain relative name")
        return v


@router.post("/codeguard/rules/test")
def test_rule(body: RuleTestRequest) -> dict[str, Any]:
    d = body.rule
    for label, rx in (("pattern", d.pattern), ("unless", d.unless), ("call", d.call), ("files", d.files)):
        if rx and REDOS_SHAPE.search(rx):
            raise ValidationFailedError(f"{label} contains a nested/stacked quantifier that risks catastrophic backtracking; simplify it")
        if rx:
            try:
                re.compile(rx)
            except re.error as exc:
                raise ValidationFailedError(f"{label} does not compile: {exc}") from exc
    if any(len(line) > 2000 for line in body.code.splitlines()):
        raise ValidationFailedError("lines longer than 2000 characters are not accepted in the rule tester")
    rule = Rule(
        id=d.id, name=d.name, description=d.name, category="injection", severity=d.severity, confidence=d.confidence,
        languages=tuple(d.languages), kind=d.kind, cwe=tuple(d.cwe), owasp=tuple(d.owasp), remediation=d.remediation,
        fixtures=(Fixture("x", "", True), Fixture("y", "", False)), pattern=d.pattern, files=d.files, unless=d.unless, call=d.call,
        kw_equals=tuple(d.kw_equals.items()), arg0_nonconst=d.arg0_nonconst)
    problems = [p for p in validate_rule(rule) if "fixture" not in p]
    if problems:
        raise ValidationFailedError("; ".join(problems))
    hits = scan_snippet(body.filename, body.code, (rule,))
    return {"matches": [{"line": h.line, "code": h.code, "severity": h.severity, "confidence": h.confidence} for h in hits[:200]],
            "note": "This definition was only tested; it was not saved or enabled for scans."}


def _triage_hidden(project_id: str, repo: Repository, scan_id: str) -> set[str]:
    """Fingerprints that triage set aside in that scan (they are in the summary's suppressed list)."""
    try:
        data = json.loads(repo.read_scan_output(project_id, scan_id, "codeguard_summary.json"))
    except (RecordNotFoundError, ValueError, OSError):
        return set()
    items = data.get("suppressed", []) if isinstance(data, dict) else []
    return {str(s["fingerprint"]) for s in items if isinstance(s, dict) and s.get("source") == "triage" and s.get("fingerprint")}


@router.get("/projects/{project_id}/codeguard/compare")
def compare_scans(project_id: str, repo: Repository, base: Annotated[str, Query(min_length=1, max_length=64)],
                  head: Annotated[str, Query(min_length=1, max_length=64)]) -> dict[str, Any]:
    """Diff two CodeGuard scans by stable fingerprint: new / fixed / unchanged."""
    def load(scan_id: str) -> dict[str, dict[str, Any]]:
        try:
            scan = repo.get_scan(project_id, scan_id)  # raises when the scan is not in this project (tenant/project isolation)
            data = json.loads(repo.read_scan_output(project_id, scan.scan_id, "codeguard_findings.json"))
        except RecordNotFoundError as exc:
            raise NotFoundError("CodeGuard results not found for that scan") from exc
        return {f["fingerprint"]: f for f in data.get("findings", [])}

    a, b = load(base), load(head)
    hidden = _triage_hidden(project_id, repo, head)
    def brief(f: dict[str, Any]) -> dict[str, Any]:
        return {k: f[k] for k in ("fingerprint", "rule_id", "title", "severity", "confidence", "path", "line")}

    new = [brief(b[k]) for k in b if k not in a]
    fixed = [brief(a[k]) for k in a if k not in b and k not in hidden]  # hidden by triage is not fixed
    unchanged = len(set(a) & set(b))
    return {"base": base, "head": head, "new": new, "fixed": fixed, "unchanged": unchanged,
            "summary": {"new": len(new), "fixed": len(fixed), "unchanged": unchanged, "hidden_by_triage": len([k for k in a if k not in b and k in hidden])}}
