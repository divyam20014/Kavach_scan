"""Headless CodeGuard run for CI/CD: scan a checkout, compare with a baseline file, gate, and write SARIF/Markdown/JSON.

Nothing here talks to a Git host or any network service, and no tokens are read. A pipeline step decides what to do
with the files (upload the SARIF, append the Markdown to the job summary, fail on the exit code).

Exit codes: 0 gate passed | 1 gate failed | 2 usage or configuration error | 3 scan incomplete (an engine failed) and
`allow_incomplete` was not set. A failed gate takes precedence over incomplete.

Baselines are a JSON file because a fresh CI runner has no scan history. A baseline is never edited by a run; a new one
is written only on request, and baseline findings that this run could not assess (their engine did not complete) are
carried forward instead of being dropped.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.codeguard import ENGINE_VERSION, engine
from app.codeguard.ci import report, sarif
from app.codeguard.intel import baseline as bl
from app.codeguard.runner import _evidence  # noqa: PLC2701 - the stored finding shape, shared so CI output matches the workbench

BASELINE_FORMAT = "kavach-codeguard-baseline/1"
MAX_BASELINE_BYTES = 20 * 1024 * 1024
CONF_RANK = {"confirmed": 3, "probable": 2, "potential": 1, "needs_review": 0}
EXIT_PASSED, EXIT_FAILED, EXIT_USAGE, EXIT_INCOMPLETE = 0, 1, 2, 3
_SHA = re.compile(r"^[0-9a-f]{40}$")
_REF = re.compile(r"^[\w./-]{1,200}$")


class CiError(ValueError):
    """Bad input or configuration; the message is shown to the operator (exit code 2)."""


@dataclass
class CiResult:
    exit_code: int
    gate: dict[str, Any]
    findings: list[dict[str, Any]]
    engines: list[dict[str, Any]]
    comparison: dict[str, Any] | None
    sarif: dict[str, Any]
    markdown: str
    baseline_doc: dict[str, Any]
    context: dict[str, str] = field(default_factory=dict)
    hidden_by_triage: int = 0

    def as_json(self) -> dict[str, Any]:
        return {"gate": self.gate, "context": self.context, "engines": self.engines, "findings": self.findings, "comparison": self.comparison}


def detect_context(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Commit, branch and provider from well-known CI variables (labels only; nothing is looked up or sent)."""
    e = env if env is not None else os.environ
    table = (("github", "GITHUB_SHA", ("GITHUB_HEAD_REF", "GITHUB_REF_NAME")), ("gitlab", "CI_COMMIT_SHA", ("CI_MERGE_REQUEST_SOURCE_BRANCH_NAME", "CI_COMMIT_REF_NAME")),
             ("azure-devops", "BUILD_SOURCEVERSION", ("SYSTEM_PULLREQUEST_SOURCEBRANCH", "BUILD_SOURCEBRANCHNAME")), ("jenkins", "GIT_COMMIT", ("CHANGE_BRANCH", "BRANCH_NAME")))
    for provider, sha_var, branch_vars in table:
        sha = e.get(sha_var, "")
        if sha:
            branch = next((e[v] for v in branch_vars if e.get(v)), "")
            return {"provider": provider, "commit": sha if _SHA.match(sha) else "", "branch": branch if _REF.match(branch) else ""}
    return {"provider": "", "commit": "", "branch": ""}


def load_baseline(path: Path) -> bl.ScanSnapshot:
    try:
        if path.stat().st_size > MAX_BASELINE_BYTES:
            raise CiError(f"baseline {path} is larger than {MAX_BASELINE_BYTES // (1024 * 1024)} MB")
        doc = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise CiError(f"cannot read baseline {path}: {exc.strerror or exc}") from exc
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise CiError(f"baseline {path} is not valid JSON: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("format") != BASELINE_FORMAT:
        raise CiError(f"baseline {path} is not a {BASELINE_FORMAT} file")
    findings = doc.get("findings")
    if not isinstance(findings, list) or not all(isinstance(f, dict) and isinstance(f.get("fingerprint"), str) and f.get("severity") in bl.SEV_RANK for f in findings):
        raise CiError(f"baseline {path} has malformed findings")
    eps = {(str(e.get("method")), str(e.get("path"))): e for e in doc.get("endpoints", []) if isinstance(e, dict)}
    src: dict[str, Any] = doc["source"] if isinstance(doc.get("source"), dict) else {}
    engines = {str(k): str(v) for k, v in (doc.get("engines") or {}).items()}
    return bl.ScanSnapshot("baseline", str(doc.get("created_at", "")), str(src.get("branch", "")), str(src.get("commit", "")), "ci",
                           str(doc.get("completeness", "partial")), engines, {f["fingerprint"]: f for f in findings}, eps)


def _brief(f: dict[str, Any]) -> dict[str, Any]:
    return {k: f.get(k) for k in ("fingerprint", "rule_id", "title", "severity", "confidence", "path", "line", "engine")}


def _gate(threshold: str, min_conf: str, head: list[dict[str, Any]], cmp: bl.Comparison | None, incomplete: bool, allow_incomplete: bool) -> dict[str, Any]:
    t, c = bl.SEV_RANK[threshold], CONF_RANK[min_conf]

    def counts(f: dict[str, Any]) -> bool:
        return bl.SEV_RANK.get(f["severity"], 0) >= t and CONF_RANK.get(f["confidence"], 0) >= c

    reasons: list[str] = []
    if cmp is None:
        failing = [f for f in head if counts(f)]
        if failing:
            reasons.append(f"{len(failing)} finding(s) at or above {threshold} (no baseline, so all count as new)")
        control: list[Any] = []
    else:
        failing = [f for f in [*cmp.new, *cmp.reopened] if counts(f)]
        control = [*cmp.control_regressions, *cmp.new_exposures]
        if failing:
            reasons.append(f"{len(failing)} new or reopened finding(s) at or above {threshold}")
        if cmp.control_regressions:
            reasons.append(f"{len(cmp.control_regressions)} authentication/authorization regression(s) on existing routes")
        if cmp.new_exposures:
            reasons.append(f"{len(cmp.new_exposures)} new route(s) with no authentication detected")
    failed = bool(failing or control)
    if incomplete:
        reasons.append("one or more engines did not complete, so the result may be missing findings")
    status = "failed" if failed else ("incomplete" if incomplete and not allow_incomplete else "passed")
    return {"status": status, "threshold": threshold, "min_confidence": min_conf, "failing_findings": len(failing), "reasons": reasons,
            "incomplete_allowed": bool(incomplete and allow_incomplete)}


def run(root: Path, *, engines: tuple[str, ...] = engine.DEFAULT_ENGINES, exclude: tuple[str, ...] = (), baseline: Path | None = None,
        fail_on: str = "high", min_confidence: str = "potential", allow_incomplete: bool = False,
        context: dict[str, str] | None = None, triage: bool = True, advisories: Any = None,
        only_paths: frozenset[str] | None = None, dependency_hint: str = "") -> CiResult:
    if fail_on not in bl.SEV_RANK:
        raise CiError(f"--fail-on must be one of {', '.join(bl.SEV_RANK)}")
    if min_confidence not in CONF_RANK:
        raise CiError(f"--min-confidence must be one of {', '.join(CONF_RANK)}")
    if not root.is_dir():
        raise CiError(f"{root} is not a directory")
    unknown = [e for e in engines if e not in engine.RUNNERS]
    if unknown:
        raise CiError(f"unknown engine(s): {', '.join(unknown)}")
    base = load_baseline(baseline) if baseline is not None else None
    if base is not None and only_paths is not None:  # compare like with like: the changed files only
        base.findings = {k: v for k, v in base.findings.items() if v.get("path") in only_paths}
        base.endpoints = {k: v for k, v in base.endpoints.items() if v.get("file") in only_paths}
    ctx = context if context is not None else detect_context()
    result = engine.run_scan(root, engines, exclude=exclude, triage=triage, advisories=advisories)
    if only_paths is not None:  # a hook run: report only the changed files (the whole repo was still analysed)
        result.findings = [f for f in result.findings if f.path in only_paths]
        result.endpoints = [e for e in result.endpoints if e.file in only_paths]
    head = [_evidence(f) for f in result.findings[:5000]]
    statuses: list[dict[str, Any]] = [{"name": s.name, "status": s.status, "findings": s.findings, "error": s.error, "warnings": s.warnings[:5]} for s in result.statuses]
    incomplete = bool(result.failed_engines)
    completeness = "partial" if incomplete or any(s.status == "skipped" for s in result.statuses) else "complete"
    head_snap = bl.ScanSnapshot("head", datetime.now(UTC).isoformat(), ctx.get("branch", ""), ctx.get("commit", ""), "ci", completeness,
                                {s["name"]: s["status"] for s in statuses}, {f["fingerprint"]: _brief(f) for f in head},
                                {(e.method, e.path): e.__dict__ for e in result.endpoints})
    cmp = bl.compare(base, head_snap, [base, head_snap]) if base is not None else None
    cmp_dict = bl.comparison_dict(cmp, fail_on) if cmp is not None else None
    gate = _gate(fail_on, min_confidence, head, cmp, incomplete, allow_incomplete)
    caveats = list(cmp.caveats) if cmp else []
    hidden = int(result.triage_counts.get("suppressed", 0))
    if hidden:
        caveats.append(f"{hidden} finding(s) were hidden by triage (test, docs, generated code, unused dependencies) and do not count towards the gate; run with --no-triage to see them")
    caveats.append("history is not available in CI, so a finding that disappears and returns is reported as new, not reopened" if cmp else "no baseline was supplied")
    if only_paths is not None:
        caveats.append(f"limited to {len(only_paths)} changed file(s); findings elsewhere are neither new nor fixed here")
    suffix = f" ({dependency_hint})" if dependency_hint else ""
    caveats += [(f"engine {s['name']} was skipped: {s['warnings'][0]}" if s["warnings"] else f"engine {s['name']} was skipped")
                + (suffix if s["name"] == "dependencies" else "") for s in statuses if s["status"] == "skipped"]
    state = {}
    if cmp is not None:
        state = {**{f["fingerprint"]: "new" for f in [*cmp.new, *cmp.reopened]}, **{f["fingerprint"]: "unchanged" for f in cmp.existing}}
    notes = [("error", f"engine {s['name']} failed: {s['error']}") for s in statuses if s["status"] == "failed"]
    notes += [("warning", c) for c in caveats[:10]]
    sar = sarif.build(head, state_by_fingerprint=state, notifications=notes, execution_successful=not incomplete)
    md = report.build(gate, cmp_dict, head, statuses, caveats)
    carried: list[dict[str, Any]] = []
    if cmp is not None:
        carried = [{**f, "carried_forward": True} for f in cmp.not_assessed]
        for f in carried:
            f.pop("note", None)
    baseline_doc = {"format": BASELINE_FORMAT, "engine_version": ENGINE_VERSION, "created_at": head_snap.finished_at,
                    "source": {"commit": ctx.get("commit", ""), "branch": ctx.get("branch", "")}, "completeness": completeness,
                    "engines": head_snap.engines, "findings": [*head_snap.findings.values(), *carried],
                    "endpoints": [{"method": e.method, "path": e.path, "auth": e.auth, "authz": e.authz, "auth_evidence": e.auth_evidence, "file": e.file, "line": e.line}
                                  for e in result.endpoints]}
    code = EXIT_FAILED if gate["status"] == "failed" else (EXIT_INCOMPLETE if gate["status"] == "incomplete" else EXIT_PASSED)
    return CiResult(code, gate, head, statuses, cmp_dict, sar, md, baseline_doc, ctx, hidden)
