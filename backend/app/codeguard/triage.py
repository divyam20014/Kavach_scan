"""Deterministic triage: a verdict for every finding, and the findings that are certainly noise set aside.

Plain rules, no scoring model and no network. Severity is never changed. Each decision names the rule ids
that made it (`TRI-NN`). Evaluation order for one finding:

1. protection (`TRI-P*`): a secret, a finding reached from a route, a critical confirmed finding are never hidden;
2. suppression (`TRI-01`..`TRI-04`): test path, dependency not imported, generated code, docs and examples;
   an operator's `triage_keep` entry keeps the finding visible (`TRI-K1`);
3. ranking: `act_now`, `low_priority`, else `review`.

Reasons name rules and paths only; a secret value never appears here."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from app.codeguard.correlate import FIXTURE_PATH, Suppressed, is_secret_finding
from app.codeguard.model import EngineFinding

VERDICTS = ("act_now", "review", "low_priority")
HEADER_CHARS = 2000


@dataclass(frozen=True)
class Rule:
    id: str
    kind: str  # suppress | protect | rank
    summary: str


RULES: tuple[Rule, ...] = (
    Rule("TRI-01", "suppress", "finding in a test or fixture path"),
    Rule("TRI-02", "suppress", "vulnerable dependency that is not imported anywhere in scope"),
    Rule("TRI-03", "suppress", "generated code or build output"),
    Rule("TRI-04", "suppress", "documentation or example source"),
    Rule("TRI-P1", "protect", "a secret finding is never hidden"),
    Rule("TRI-P2", "protect", "a finding reached from a route is never hidden"),
    Rule("TRI-P3", "protect", "a critical, confirmed finding is never hidden"),
    Rule("TRI-K1", "protect", "kept by a triage_keep entry"),
    Rule("TRI-R1", "rank", "high impact, reached from a route"),
    Rule("TRI-R2", "rank", "high impact, taint trace of three or more steps"),
    Rule("TRI-R3", "rank", "high impact secret outside test paths"),
    Rule("TRI-R4", "rank", "high impact, dependency is imported"),
    Rule("TRI-L1", "rank", "low or informational severity"),
    Rule("TRI-L2", "rank", "weak confidence at medium severity or below"),
    Rule("TRI-L3", "rank", "dependency used only in development, or only transitively"),
    Rule("TRI-L4", "rank", "unreachable from any route in scope"),
    Rule("TRI-L5", "rank", "secret in a test path"),
)

_GENERATED_PATH = re.compile(r"(?:^|/)(?:dist|build|out|\.next|node_modules|__generated__)(?:/|$)")
_GENERATED_HEADER = re.compile(r"@generated|Code generated|DO NOT EDIT")
_DOCS_PATH = re.compile(r"(?i)(?:^|/)(?:docs?|examples?|samples?)/|\.md$")
_HIGH = ("critical", "high")
_WEAK = ("potential", "needs_review")
_LOW_SEV = ("low", "informational")


@dataclass
class TriageResult:
    findings: list[EngineFinding] = field(default_factory=list)
    suppressed: list[Suppressed] = field(default_factory=list)
    counts: dict[str, Any] = field(default_factory=dict)


def _suppression(f: EngineFinding, files: dict[str, str]) -> tuple[str, str] | None:
    if FIXTURE_PATH.search(f.path):
        return "TRI-01", "finding in a test or fixture path"
    if f.extra.get("dep_use") == "not_imported_in_scope":
        return "TRI-02", "the vulnerable package is declared but never imported in scope"
    if _GENERATED_PATH.search(f.path) or _GENERATED_HEADER.search(
        files.get(f.path, "")[:HEADER_CHARS]
    ):
        return "TRI-03", "generated code or build output"
    if _DOCS_PATH.search(f.path):
        return "TRI-04", "documentation or example source"
    return None


def _protection(f: EngineFinding, secret: bool) -> str | None:
    if secret:
        return "TRI-P1"
    if f.extra.get("reachability") == "confirmed_reachable":
        return "TRI-P2"
    if f.severity == "critical" and f.confidence == "confirmed":
        return "TRI-P3"
    return None


def _rank(f: EngineFinding, secret: bool) -> tuple[str, list[str]]:
    reach = f.extra.get("reachability", "")
    use = f.extra.get("dep_use", "")
    in_tests = bool(FIXTURE_PATH.search(f.path))
    rules: list[str] = []
    if f.severity in _HIGH and f.confidence in ("confirmed", "probable"):
        if reach == "confirmed_reachable":
            rules.append("TRI-R1")
        if len(f.trace) >= 3:
            rules.append("TRI-R2")
        if secret and not in_tests:
            rules.append("TRI-R3")
        if use == "imported":
            rules.append("TRI-R4")
        if rules:
            return "act_now", rules
    if secret and in_tests:
        rules.append("TRI-L5")
    if f.severity in _LOW_SEV:
        rules.append("TRI-L1")
    if f.confidence in _WEAK and f.severity in ("medium", *_LOW_SEV):
        rules.append("TRI-L2")
    if use in ("dev_only", "transitive"):
        rules.append("TRI-L3")
    if reach == "unreachable_in_scope":
        rules.append("TRI-L4")
    return ("low_priority", rules) if rules else ("review", [])


def apply(
    findings: list[EngineFinding],
    *,
    files: dict[str, str] | None = None,
    keep: Callable[[EngineFinding], bool] | None = None,
) -> TriageResult:
    files = files or {}
    res = TriageResult()
    by_rule: dict[str, int] = {}
    tally = dict.fromkeys(VERDICTS, 0)
    ordered = sorted(findings, key=lambda f: (f.path, f.line, f.rule_id, f.fingerprint))
    for f in ordered:
        secret = is_secret_finding(f)
        protected = _protection(f, secret)
        rules: list[str] = [protected] if protected else []
        kept_by_operator = False
        if protected is None:
            hit = _suppression(f, files)
            if hit is not None:
                if keep is not None and keep(f):
                    kept_by_operator = True
                    rules.append("TRI-K1")
                else:
                    rid, why = hit
                    res.suppressed.append(
                        Suppressed(
                            f.rule_id,
                            f.path,
                            f.line,
                            f"triage {rid}: {why}",
                            source="triage",
                            rule=rid,
                            fingerprint=f.fingerprint,
                        )
                    )
                    by_rule[rid] = by_rule.get(rid, 0) + 1
                    continue
        verdict, ranked = _rank(f, secret)
        if kept_by_operator and verdict == "low_priority":
            verdict = "review"  # an operator asked for it to stay: at least review
        f.extra["triage"] = verdict
        f.extra["triage_rules"] = ",".join(sorted({*rules, *ranked}))
        tally[verdict] += 1
        res.findings.append(f)
    res.counts = {
        **tally,
        "suppressed": len(res.suppressed),
        "by_rule": dict(sorted(by_rule.items())),
        "reachability_available": any("reachability" in f.extra for f in findings),
    }
    return res
