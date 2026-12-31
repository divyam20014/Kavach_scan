"""CodeGuard job runner: integrates the analysis library with the existing job system.

* Repository acquisition reuses `RepoScanRunner._clone_repository` (https-only, SSRF-guarded,
  credential-alias based, shallow) or a configured local `repository_path`. Nothing from the
  repository is ever executed or installed.
* Git history is read with `git log -p` through `ctx.run_process` (the sanctioned adapter) with
  hooks, pagers, textconv and external diff drivers disabled.
* Findings are written as canonical `Finding` records. Re-observing a finding marked *fixed*
  reopens it; analyst decisions (false positive / accepted risk) are never overwritten.
* Per-engine status is persisted; any failed engine downgrades the job to "completed with
  warnings" (or failed if nothing ran), so a partially failed scan can never look clean.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from pathlib import Path
from typing import Any

from pydantic import Field

from app.codeguard import ENGINE_VERSION, engine, gitlog, logic
from app.codeguard.custom_rules import live_rules
from app.codeguard.intel.policy import validate_policy
from app.codeguard.model import EngineFinding
from app.codeguard.rules import CATALOG_VERSION, RULES
from app.core.redaction import redact, redact_text
from app.jobs.context import JobContext, JobStop, RunResult
from app.models.codeguard_rules import CUSTOM_ID_PATTERN
from app.models.common import AnalystStatus, Confidence, Severity, StrictModel, is_valid_id, new_id
from app.models.finding import DedupEvent, Finding, FindingSource
from app.models.project import ScanPolicy
from app.scanners.repo_scan.findings import RepoScanFindingWriter, _cwe_mappings
from app.scanners.repo_scan.git_clone import GitCloneArgvError, validate_git_ref
from app.scanners.repo_scan.runner import RepoScanRunner
from app.storage.errors import StorageError

log = logging.getLogger("app.codeguard")

PARAMETERS: dict[str, tuple[type, str]] = {
    "engines": (list, "Which engines to run (default: all)"),
    "exclude_paths": (list, "Glob patterns / path prefixes to skip"),
    "disabled_rules": (list, "Rule ids to disable for this scan"),
    "include_git_history": (bool, "Analyse git history when the repository has one"),
    "git_history_max_commits": (int, "Upper bound on commits read from history"),
    "git_history_since": (str, "Only analyse commits that are not reachable from this branch, tag or commit"),
    "git_ref": (str, "Branch, tag or commit to scan when the project clones from a URL"),
    "upload_id": (str, "Scan an uploaded source archive instead of the project repository"),
    "data_policy": (dict, "Sensitive-data classification overrides: {'categories': {name: {enabled, patterns, sensitivity, label}}}"),
    "intelligence": (bool, "Build the security graph, reachability and attack paths (default true)"),
    "triage": (bool, "Rank findings and set aside certain noise, with reasons (default true; false returns everything)"),
    "sbom": (bool, "Write a package inventory (SBOM) from supported manifests; exportable as CycloneDX/SPDX (default true)"),
}
GIT_LOG_MAX_BYTES = 24 * 1024 * 1024
GIT_ENV = {"GIT_TERMINAL_PROMPT": "0", "GIT_PAGER": "cat", "GIT_CONFIG_NOSYSTEM": "1", "GIT_OPTIONAL_LOCKS": "0"}
GIT_SAFE_FLAGS = ["--no-pager", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/nonexistent-hooks",
                  "-c", "core.pager=cat", "-c", "protocol.ext.allow=never", "-c", "diff.external=",
                  "-c", "core.attributesFile=/nonexistent-attrs", "-c", "log.showSignature=false"]


class CodeGuardProfile(StrictModel):
    engines: list[str] = Field(default_factory=lambda: list(engine.DEFAULT_ENGINES))
    exclude_paths: list[str] = Field(default_factory=list, max_length=100)
    disabled_rules: list[str] = Field(default_factory=list, max_length=200)
    include_git_history: bool = True
    git_history_max_commits: int = Field(default=gitlog.MAX_COMMITS, ge=1, le=gitlog.MAX_COMMITS)
    git_history_since: str = Field(default="", max_length=200)
    git_ref: str = Field(default="", max_length=200)
    upload_id: str = Field(default="", max_length=40)
    data_policy: dict[str, Any] = Field(default_factory=dict)
    intelligence: bool = True
    sbom: bool = True
    triage: bool = True


def validate_parameters(params: dict[str, Any], policy: ScanPolicy) -> list[str]:
    errors: list[str] = []
    for name, value in params.items():
        if name not in PARAMETERS:
            errors.append(f"unknown parameter {name!r} for CodeGuard")
            continue
        kind = PARAMETERS[name][0]
        if value is None:
            continue
        if kind is bool and not isinstance(value, bool):
            errors.append(f"{name} must be true or false")
        elif kind is int and (isinstance(value, bool) or not isinstance(value, int)):
            errors.append(f"{name} must be an integer")
        elif kind is list and not isinstance(value, list):
            errors.append(f"{name} must be a list")
        elif kind is str and not isinstance(value, str):
            errors.append(f"{name} must be text")
        elif kind is dict and not isinstance(value, dict):
            errors.append(f"{name} must be an object")
    eng = params.get("engines")
    if isinstance(eng, list):
        if not eng:
            errors.append("engines must select at least one engine")
        errors.extend(f"unknown engine {e!r}; choose from {engine.ALL_ENGINES}" for e in eng if e not in engine.ALL_ENGINES)
        if len(set(map(str, eng))) != len(eng):
            errors.append("engines must not repeat an entry")
    for key in ("exclude_paths", "disabled_rules"):
        val = params.get(key)
        if isinstance(val, list):
            for item in val:
                if not isinstance(item, str) or not item or len(item) > 200 or item.startswith("/") or ".." in item.split("/"):
                    errors.append(f"{key} entries must be short relative patterns without '..' (got {str(item)[:40]!r})")
                    break
    ids = {r.id for r in RULES}
    # custom rules live in the store, which validation cannot see; accept their id shape
    errors.extend(
        f"unknown rule id {r!r}" for r in (params.get("disabled_rules") or [])
        if isinstance(r, str) and r not in ids and not re.fullmatch(CUSTOM_ID_PATTERN, r)
    )
    ref = params.get("git_ref")
    if isinstance(ref, str) and ref:
        try:
            validate_git_ref(ref)
        except GitCloneArgvError as exc:
            errors.append(str(exc))
    up = params.get("upload_id")
    if isinstance(up, str) and up and not is_valid_id("source", up):
        errors.append("upload_id is not a valid uploaded-source id")
    if ref and up:
        errors.append("git_ref applies to a repository URL and cannot be combined with upload_id")
    if isinstance(params.get("data_policy"), dict):
        errors.extend(f"data_policy: {e}" for e in validate_policy(params["data_policy"])[:10])
    gm = params.get("git_history_max_commits")
    if isinstance(gm, int) and not isinstance(gm, bool) and not 1 <= gm <= gitlog.MAX_COMMITS:
        errors.append(f"git_history_max_commits must be between 1 and {gitlog.MAX_COMMITS}")
    since = params.get("git_history_since")
    if isinstance(since, str) and since:
        try:
            gitlog.validate_since_ref(since)
        except ValueError as exc:
            errors.append(f"git_history_since: {exc}")
    return errors


def build_profile(params: dict[str, Any]) -> CodeGuardProfile:
    clean = {k: v for k, v in params.items() if k in PARAMETERS and v is not None}
    return CodeGuardProfile(**clean)


SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW,
       "informational": Severity.INFORMATIONAL}
CONF = {"confirmed": Confidence.CONFIRMED, "probable": Confidence.PROBABLE, "potential": Confidence.POTENTIAL,
        "needs_review": Confidence.NEEDS_REVIEW}


class CodeGuardFindingWriter(RepoScanFindingWriter):
    """Writes engine findings as canonical records; reopens fixed findings that reappear."""

    def write_engine(self, f: EngineFinding) -> str:
        raw = f"{self.project_id}|codeguard|{f.fingerprint}"
        fp = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        source = FindingSource(tool="Kavach CodeGuard", tool_version=ENGINE_VERSION, rule_id=f.rule_id[:200], scan_id=self.scan_id)
        loc = f.path + (f":{f.line}" if f.line else "")
        trace = "\n".join(f"  {i + 1}. [{s.kind}] {s.path}:{s.line} {s.description}" + (f"\n       {s.code}" if s.code else "")
                          for i, s in enumerate(f.trace))
        detail = (f"{f.explanation or f.message}\n\nLocation: {loc}\nEngine: {f.engine} | Rule: {f.rule_id} | "
                  f"Engine version {ENGINE_VERSION} | Rule catalog {CATALOG_VERSION}\n"
                  f"OWASP: {', '.join(f.owasp) or 'n/a'} | CWE: {', '.join(f'CWE-{c}' for c in f.cwe) or 'n/a'}\n"
                  + (f"\nFlagged code:\n  {f.code}\n" if f.code else "")
                  + (f"\nEvidence path (source -> sink):\n{trace}\n" if trace else "")
                  + (f"\nImpact: {f.impact}\n" if f.impact else "")
                  + (f"\nSecure example:\n  {f.secure_example}\n" if f.secure_example else "")
                  + "".join(f"\n{k}: {v}" for k, v in f.extra.items() if k not in ("value_fingerprint",) and v))
        return self._write_cg(fp, source, f, detail, loc)

    def _write_cg(self, fp: str, source: FindingSource, f: EngineFinding, detail: str, loc: str) -> str:
        existing_id = self._existing.get(fp)
        if existing_id is not None:
            def apply(current: Finding) -> Finding:
                update: dict[str, Any] = {
                    "sources": (current.sources + [source])[-200:],
                    "dedup_history": (current.dedup_history + [DedupEvent(action="reobserved", note=f"scan {self.scan_id}")])[-500:],
                    "scan_id": self.scan_id,
                }
                if f.engine == "dependencies" and f.extra.get("snapshot"):
                    # advisory data can change between scans (new fix, KEV, rescored): stay current
                    update.update(
                        summary=redact_text(f.message, max_chars=2000),
                        technical_detail=redact_text(detail, max_chars=19_000),
                        severity=SEV.get(f.severity, Severity.LOW),
                        confidence=CONF.get(f.confidence, Confidence.POTENTIAL),
                        cwe_ids=list(f.cwe[:20]),
                        mappings=_cwe_mappings(f.cwe[:20], f"CodeGuard rule {f.rule_id}"),
                        remediation=redact_text(f.remediation, max_chars=4000),
                    )
                if current.analyst_status == AnalystStatus.FIXED:
                    update["analyst_status"] = AnalystStatus.RETEST_NEEDED  # reopened: it is back after being fixed
                    update["dedup_history"] = (update["dedup_history"] + [DedupEvent(
                        action="reobserved", note=f"REOPENED: previously fixed, observed again in scan {self.scan_id}")])[-500:]
                return current.model_copy(update=update)
            try:
                self.repo.update_finding(self.project_id, existing_id, apply)
                self.reobserved.append(existing_id)
                return existing_id
            except Exception:  # noqa: BLE001 - deleted meanwhile: create a new record
                log.debug("finding %s vanished; creating anew", existing_id)
        finding_id = new_id("finding")
        finding = Finding(
            finding_id=finding_id, project_id=self.project_id, scan_id=self.scan_id, fingerprint=fp,
            title=(f.title or f.rule_id)[:200], summary=redact_text(f.message, max_chars=2000),
            technical_detail=redact_text(detail, max_chars=19_000), category=f"codeguard_{f.category or f.engine}"[:200],
            component=loc[:200], severity=SEV.get(f.severity, Severity.LOW), confidence=CONF.get(f.confidence, Confidence.POTENTIAL),
            cwe_ids=list(f.cwe[:20]), mappings=_cwe_mappings(f.cwe[:20], f"CodeGuard rule {f.rule_id}"),
            remediation=redact_text(f.remediation, max_chars=4000), rule_id=f.rule_id[:200], sources=[source],
            parameter=str(f.extra.get("param", ""))[:200], method=(f.extra.get("method") if str(f.extra.get("method", "")).isalpha()
                                                                  and str(f.extra.get("method", "")).isupper() and 3 <= len(f.extra.get("method", "")) <= 10 else None),
        )
        self.repo.create_finding(finding)
        self.created.append(finding_id)
        return finding_id


def _evidence(f: EngineFinding) -> dict[str, Any]:
    return {"fingerprint": f.fingerprint, "rule_id": f.rule_id, "engine": f.engine, "title": f.title, "message": f.message,
            "severity": f.severity, "confidence": f.confidence, "path": f.path, "line": f.line, "cwe": f.cwe, "owasp": f.owasp,
            "code": f.code, "trace": [s.__dict__ for s in f.trace], "remediation": f.remediation,
            "secure_example": f.secure_example, "impact": f.impact, "explanation": f.explanation,
            "extra": {k: v for k, v in f.extra.items() if k != "author"}}


class CodeGuardRunner(RepoScanRunner):
    name: str = "codeguard"

    def validate_parameters(self, params: dict[str, Any], policy: ScanPolicy) -> list[str]:
        return validate_parameters(params, policy)

    def run(self, ctx: JobContext) -> RunResult:  # noqa: C901
        project = ctx.repo.get_project(ctx.project_id)
        ctx.stage("preparing", 2)
        profile = build_profile(dict(ctx.scan.parameters))
        source: dict[str, Any]
        if profile.upload_id:
            try:
                upload = ctx.repo.get_source_upload(ctx.project_id, profile.upload_id)
                repo_path = ctx.repo.source_upload_tree(ctx.project_id, profile.upload_id)
            except StorageError as exc:
                ctx.error(f"uploaded source {profile.upload_id} is not available: {exc}")
                return RunResult(failed=True, errors=["uploaded source not found"])
            shallow = False
            source = {"kind": "upload", "upload_id": upload.upload_id, "filename": upload.filename,
                      "sha256": upload.sha256, "files": upload.file_count, "skipped": upload.skipped_count}
            if upload.skipped_count:
                ctx.warn(f"{upload.skipped_count} archive entries were not extracted and are not analysed "
                         f"(e.g. {upload.skipped[0].path}: {upload.skipped[0].reason})")
        elif project.repository_url:
            cloned = self._clone_repository(ctx, project, profile.git_ref or None)
            if cloned is None:
                return RunResult(failed=True, errors=["repository clone failed"])
            repo_path = cloned
            shallow = True
            source = {"kind": "git_url", "url": project.repository_url, "ref": profile.git_ref or "(default branch)"}
        elif project.repository_path:
            if profile.git_ref:
                ctx.error("git_ref needs a project that clones from a repository URL; a local path is scanned "
                          "as it is and is never checked out to another revision")
                return RunResult(failed=True, errors=["git_ref is not applicable to a local repository path"])
            repo_path = Path(project.repository_path)
            if not repo_path.is_dir():
                ctx.error(f"configured repository path is not a directory: {project.repository_path}")
                return RunResult(failed=True, errors=["repository path not found"])
            shallow = (repo_path / ".git" / "shallow").exists()
            source = {"kind": "local_path", "path": project.repository_path}
        else:
            ctx.error("no repository path, repository URL or uploaded source is available for this scan")
            return RunResult(failed=True, errors=["no repository configured"])

        git_exe = self.git_availability()
        has_history = (repo_path / ".git").is_dir()
        if has_history and git_exe:
            for key, args in (("commit", ["rev-parse", "HEAD"]), ("branch", ["rev-parse", "--abbrev-ref", "HEAD"])):
                try:
                    r = ctx.run_process([git_exe, *GIT_SAFE_FLAGS, "-C", str(repo_path), *args], allowed_executables=[git_exe], timeout=30,
                                        max_output_bytes=4096, extra_env=dict(GIT_ENV))
                    val = r.stdout.decode("utf-8", errors="replace").strip() if r.exit_code == 0 else ""
                except Exception as exc:  # noqa: BLE001 - provenance is best effort; a scan must not fail for it
                    log.warning("codeguard: could not read git %s: %s", key, exc)
                    val = ""
                if re.fullmatch(r"[0-9a-f]{40}", val) if key == "commit" else re.fullmatch(r"[\w./-]{1,200}", val or "!"):
                    source[key] = val if not (key == "branch" and val == "HEAD") else "(detached HEAD)"
        # Custom rules are part of the scan's rule set. An unreadable store is reported (summary,
        # warning, partial completeness) rather than silently scanning without the operator's rules.
        custom: tuple[Any, ...] = ()
        custom_error = ""
        try:
            custom = live_rules(ctx.repo.get_codeguard_rules())
        except StorageError as exc:
            custom_error = f"custom rules could not be loaded and were NOT applied: {exc}"
        rules = tuple(r for r in (*RULES, *custom) if r.id not in set(profile.disabled_rules))
        history_note = ""

        def git_log() -> str | None:
            nonlocal history_note
            if not profile.include_git_history or not has_history or not git_exe:
                return None
            if shallow:
                history_note = "repository clone is shallow: only the fetched commits can be analysed"
            argv = [git_exe, *GIT_SAFE_FLAGS, "-C", str(repo_path), *gitlog.log_args(profile.git_history_since), f"--max-count={profile.git_history_max_commits + 1}"]  # one extra commit makes truncation detectable
            result = ctx.run_process(argv, allowed_executables=[git_exe], timeout=240, max_output_bytes=GIT_LOG_MAX_BYTES,
                                     extra_env=dict(GIT_ENV))
            if result.exit_code != 0:
                ctx.warn(f"git history: git log exited with {result.exit_code}; history analysis skipped")
                return None
            if result.stdout_truncated:
                ctx.warn("git history: output exceeded the size cap and was truncated; older commits were not analysed")
            return result.stdout.decode("utf-8", errors="replace")

        stage_pct = {"inventory": 10, "injection": 25, "sast": 40, "authentication": 50, "authorization": 58,
                     "api_security": 66, "secrets": 74, "configuration": 80, "dependencies": 86, "git_history": 90,
                     "sensitive_data": 92, "iac": 93, "container": 93, "contract": 93, "business_logic": 94, "rules": 94, "correlation": 94, "intelligence": 95, "triage": 96, "sbom": 97}

        def on_stage(name: str) -> None:
            ctx.stage(f"codeguard: {name}", stage_pct.get(name))

        stop: JobStop | None = None
        result: engine.ScanResult | None = None
        try:
            result = engine.run_scan(repo_path, profile.engines, checkpoint=ctx.checkpoint, catalog=self.cve_catalog, advisories=self.advisories,
                                     git_log=git_log, rules=rules, on_stage=on_stage, exclude=tuple(profile.exclude_paths),
                                     git_history_max_commits=profile.git_history_max_commits,
                                     data_policy=profile.data_policy or None, intelligence=profile.intelligence, sbom=profile.sbom, triage=profile.triage)
        except JobStop as exc:
            stop = exc
            ctx.emit("partial", f"CodeGuard stopped early ({exc}); partial results are not persisted", level="warning")
        if stop is not None:
            raise stop
        assert result is not None

        # Persisting findings is one atomic file write each, so with thousands of findings this
        # stage is slow. Report real progress through it (97 -> 99) instead of sitting still,
        # and honour cancellation between writes.
        ctx.stage("findings", 97)
        writer = CodeGuardFindingWriter(ctx.repo, ctx.project_id, ctx.scan_id)
        total_findings = len(result.findings)
        for i, f in enumerate(result.findings, start=1):
            if i % 25 == 0:
                ctx.checkpoint()
                ctx.set_percent(97 + 2 * i / total_findings)
            writer.write_engine(f)
            ctx.incr(f"findings_{f.severity}")
        by_sev: dict[str, int] = {}
        for f in result.findings:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        warnings: list[str] = []
        for st in result.statuses:
            for w in st.warnings[:10]:
                warnings.append(f"{st.name}: {w}")
            if st.status == "failed":
                warnings.append(f"{st.name}: engine did not complete ({st.error}) -- results for this engine are missing")
        if history_note:
            warnings.append(f"git_history: {history_note}")
        if custom_error:
            warnings.append(custom_error)
        for w in warnings[:40]:
            ctx.warn(w)
        summary = {
            "engine_version": ENGINE_VERSION, "rule_catalog": CATALOG_VERSION,
            "engines": [{"name": s.name, "status": s.status, "findings": s.findings, "files_analyzed": s.files_analyzed,
                         "duration_ms": s.duration_ms, "warnings": s.warnings[:20], "error": s.error,
                         "description": engine.ENGINE_DESCRIPTIONS.get(s.name, "")} for s in result.statuses],
            "failed_engines": result.failed_engines,
            "findings_total": len(result.findings), "findings_by_severity": by_sev,
            "findings_created": len(writer.created), "findings_reobserved": len(writer.reobserved),
            "duplicates_merged": result.duplicates_merged,
            "suppressed": [s.__dict__ for s in result.suppressed],
            "triage": result.triage_counts,
            "endpoints": len(result.endpoints), "versions": {k: v for k, v in result.versions.items() if k != "rules"},
            "rules_enabled": len(rules),
            "custom_rules": [{"id": r.id, "version": r.version} for r in custom if r in rules],
            "custom_rules_error": custom_error, "exclusions": profile.exclude_paths, "disabled_rules": profile.disabled_rules,
            "history_note": history_note, "limitations": result.limitations, "source": source,
            "data_policy": result.data_policy.describe() if result.data_policy else [],
            "intelligence": ({"status": "failed", "error": result.intel_error} if result.intel_error else
                             {"status": "completed", **result.intel.summary} if result.intel else {"status": "skipped"}),
            "completeness": "partial" if result.failed_engines or custom_error or any(s.status == "skipped" for s in result.statuses) else "complete",
        }
        ctx.write_output("codeguard_summary.json", _json(summary))
        ctx.write_output("codeguard_findings.json", _json({"findings": [_evidence(f) for f in result.findings[:5000]]}))
        ctx.write_output("codeguard_api_inventory.json", _json({"endpoints": [e.__dict__ for e in result.endpoints]}))
        ctx.write_output("codeguard_coverage.json", _json(result.inventory.coverage()))
        if result.intel_error:
            ctx.warn(f"intelligence: the security graph / reachability / attack-path layer failed ({result.intel_error}); other results are unaffected")
        if result.intel is not None:
            for w in result.intel.warnings[:5]:
                ctx.warn(f"intelligence: {w}")
            ctx.write_output("codeguard_graph.json", _json(result.intel.graph.as_dict()))
            ctx.write_output("codeguard_reachability.json", _json({"findings": [r.as_dict() for r in result.intel.reach[:5000]],
                                                                   "summary": result.intel.summary["reachability"],
                                                                   "call_graph": result.intel.summary["call_graph"],
                                                                   "limitations": result.intel.summary["limitations"]}))
            ctx.write_output("codeguard_attack_paths.json", _json({"paths": [p.as_dict() for p in result.intel.paths],
                                                                   "summary": result.intel.summary["attack_paths"],
                                                                   "limitations": result.intel.summary["limitations"]}))
        ctx.write_output("codeguard_dataflow.json", _json({"flows": [fl.as_dict() for fl in result.flows[:5000]],
                                                           "policy": result.data_policy.describe() if result.data_policy else []}))
        if result.iac_result is not None:
            ctx.write_output("codeguard_iac.json", _json({"summary": result.iac_result.summary(), "resources": [r.as_dict() for r in result.iac_result.resources[:5000]],
                                                          "files": [{"path": u.path, "kind": u.kind, "parsed": u.parsed, "note": u.note,
                                                                     "resources": len(u.resources), "findings": len(u.findings)} for u in result.iac_result.units[:2000]]}))
        if result.container_result is not None:
            cr = result.container_result
            ctx.write_output("codeguard_containers.json", _json({
                "summary": cr.summary(), "images": cr.images[:2000], "services": cr.services[:2000],
                "files": [{"path": u.path, "kind": u.kind, "parsed": u.parsed, "note": u.note, "findings": len(u.findings)} for u in cr.units[:2000]]}))
        if result.contract_result is not None:
            kr = result.contract_result
            ctx.write_output("codeguard_contract.json", _json({
                "summary": kr.summary(), "specs": kr.specs, "operations": kr.operations[:5000], "undocumented": kr.undocumented[:2000],
                "files": [{"path": u.path, "parsed": u.parsed, "note": u.note, "findings": len(u.findings)} for u in kr.units[:500]]}))
        if result.logic_result is not None:
            lr = result.logic_result
            ctx.write_output("codeguard_business_logic.json", _json({"summary": lr.summary(), "flows": lr.flows[:2000],
                                                                     "limitations": logic.LIMITATIONS}))
        if result.sbom_error:
            ctx.warn(f"sbom: the package inventory failed ({result.sbom_error}); other results are unaffected")
        if result.sbom is not None:
            for w in result.sbom.warnings[:10]:
                ctx.warn(f"sbom: {w}")
            ctx.write_output("codeguard_sbom.json", _json({"components": [c.as_dict() for c in result.sbom.components],
                                                           "summary": result.sbom.summary(), "warnings": result.sbom.warnings[:50]}))
        if result.failed_engines and len(result.failed_engines) == len(result.statuses):
            return RunResult(failed=True, errors=["every selected engine failed"], warnings=warnings[:40])
        return RunResult(warnings=warnings[:40])


def _json(data: Any) -> bytes:
    safe = redact(json.loads(json.dumps(data, default=str)), max_items=20_000)
    return json.dumps(safe, indent=2, ensure_ascii=False).encode("utf-8")
