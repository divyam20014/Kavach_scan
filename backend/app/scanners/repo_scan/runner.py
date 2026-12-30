"""Repository scan job runner (module `repo_scan`).

Runs each selected custom engine (secrets, sast, dependencies) against the project's
configured `repository_path`, one after another; a failure in one engine never aborts the
others -- each is reported independently in `repo_scan_summary.json`, mirroring how the
native web scanner continues past a single failed check rather than aborting the whole
scan.

Every engine here is pure Python: no subprocess, no external binary, no downloaded
database (see `secrets_scanner.py`, `sast_scanner.py`, `dependency_scanner.py`). The only
subprocess this runner still uses is `git` itself, to clone `project.repository_url` when
configured -- cloning a repository is a VCS operation, not a scanning engine, and is
unrelated to this change.

Safety properties:
- `targets` carries no real meaning for this module (the real "target" is the project's
  `repository_path`, not a URL) -- `check_targets` accepts a single placeholder, the same
  pattern `app/scanners/apisec/runner.py` already uses for its own non-URL target shape;
- `ctx.checkpoint()` is threaded through every engine's file-walk loop, so cancellation,
  the kill switch, an expired authorization, and the job's own duration budget all
  interrupt a long scan exactly as they do for every network-driven runner in this
  project, even though these engines never make a network call themselves.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.advisory.store import AdvisoryStore
from app.core.redaction import redact
from app.jobs.context import JobContext, JobStop, RunResult
from app.models.project import Project, ScanPolicy
from app.scanners.repo_scan.dependency_scanner import scan as scan_dependencies
from app.scanners.repo_scan.findings import RepoScanFindingWriter
from app.scanners.repo_scan.git_clone import (
    GIT_CLONE_ENV,
    GitCloneArgvError,
    build_clone_argv,
    build_commit_checkout_argvs,
    is_commit_ref,
)
from app.scanners.repo_scan.git_credentials import (
    ASKPASS_HELPER_SOURCE,
    build_credential_env,
    resolve_credential_alias,
)
from app.scanners.repo_scan.git_ssrf_guard import (
    CloneHostBlockedError,
    check_clone_host_not_blocked,
)
from app.scanners.repo_scan.profile import RepoScanProfile, build_profile, validate_parameters
from app.scanners.repo_scan.sast_scanner import scan as scan_sast
from app.scanners.repo_scan.secrets_scanner import scan as scan_secrets
from app.scanners.webapp.components import CveCatalog, NoCveCatalog
from app.scope.engine import ScopePolicy

OUTPUT_MAX_ITEMS = 2000
MAX_PROCESS_OUTPUT_BYTES = 16 * 1024 * 1024
CLONE_TIMEOUT_SECONDS = 300
ASKPASS_HELPER_NAME = "git_askpass_helper.py"
ASKPASS_LAUNCHER_NAME = "git_askpass_helper.cmd"  # Windows only -- see git_credentials.py


def _json(data: Any) -> bytes:
    safe = redact(json.loads(json.dumps(data, default=str)), max_items=OUTPUT_MAX_ITEMS)
    return json.dumps(safe, indent=2, ensure_ascii=False).encode("utf-8")


@dataclass
class RepoScanRunner:
    name: str = "repo_scan"
    git_availability: Callable[[], str] = field(default=lambda: "")
    cve_catalog: CveCatalog = field(default_factory=NoCveCatalog)
    advisories: AdvisoryStore | None = None

    def check_targets(
        self, targets: list[str], policy: ScopePolicy
    ) -> tuple[list[str], list[tuple[int, str]]]:
        # Repo scans do not take URL targets; the real target is the project's own
        # `repository_path`. A single placeholder target is accepted (see module docstring).
        return (list(targets) or ["repo-scan"]), []

    def validate_parameters(self, params: dict[str, Any], policy: ScanPolicy) -> list[str]:
        return validate_parameters(params, policy)

    # ------------------------------------------------------------------ run

    def run(self, ctx: JobContext) -> RunResult:
        project = ctx.repo.get_project(ctx.project_id)
        if project.repository_url:
            repo_path = self._clone_repository(ctx, project)
            if repo_path is None:
                return RunResult(failed=True, errors=["repository clone failed"])
        elif project.repository_path:
            repo_path = Path(project.repository_path)
            if not repo_path.is_dir():
                ctx.error(
                    f"configured repository path is not a directory: {project.repository_path}"
                )
                return RunResult(failed=True, errors=["repository path not found"])
        else:
            ctx.error("no repository path or repository URL is configured for this project")
            return RunResult(failed=True, errors=["no repository configured"])

        profile = build_profile(dict(ctx.scan.parameters))
        ctx.write_output("profile.json", _json(profile.model_dump(mode="json")))
        ctx.emit("profile", f"repo scan profile: engines={profile.engines}")

        writer = RepoScanFindingWriter(ctx.repo, ctx.project_id, ctx.scan_id)
        summary: dict[str, Any] = {}
        stop: JobStop | None = None
        try:
            for engine in profile.engines:
                ctx.checkpoint()
                ctx.stage(f"{engine} scan")
                try:
                    if engine == "secrets":
                        count, tool_warnings = self._run_secrets(ctx, profile, repo_path, writer)
                    elif engine == "sast":
                        count, tool_warnings = self._run_sast(ctx, profile, repo_path, writer)
                    else:
                        count, tool_warnings = self._run_dependencies(
                            ctx, profile, repo_path, writer
                        )
                    summary[engine] = {"status": "completed", "findings": count}
                    if tool_warnings:
                        summary[engine]["warnings"] = tool_warnings[:20]
                        for w in tool_warnings[:20]:
                            ctx.warn(f"{engine}: {w}")
                except RuntimeError as exc:
                    ctx.error(f"{engine} failed: {exc}")
                    summary[engine] = {"status": "failed", "error": str(exc)[:500]}
        except JobStop as exc:
            stop = exc
            ctx.emit("partial", f"repo scan stopped early ({exc})", level="warning")

        ctx.stage("findings", 95)
        ctx.write_output(
            "repo_scan_summary.json",
            _json(
                {
                    "engines": summary,
                    "findings_created": len(writer.created),
                    "findings_reobserved": len(writer.reobserved),
                    "limitations": profile.limitations,
                }
            ),
        )
        if stop is not None:
            raise stop
        return RunResult()

    def _clone_repository(
        self, ctx: JobContext, project: Project, ref: str | None = None
    ) -> Path | None:
        """Clone `project.repository_url` into an ephemeral, per-scan work directory. The
        SSRF guard is re-run here, immediately before the clone attempt, never once at
        project-configuration time -- narrowing the DNS-rebinding window `git_ssrf_guard`'s
        own docstring discloses as far as this application can."""
        ctx.stage("cloning repository")
        try:
            check_clone_host_not_blocked(project.repository_url, project, ctx.resolver)
        except CloneHostBlockedError as exc:
            ctx.error(f"repository URL is blocked: {exc}")
            return None
        git_executable = self.git_availability()
        if not git_executable:
            ctx.error("git is not available (not installed or not configured)")
            return None

        secret: str | None = None
        if project.repository_credential_alias:
            secret = resolve_credential_alias(project.repository_credential_alias)
            if secret is None:
                ctx.error(
                    f"could not resolve credential alias "
                    f"'{project.repository_credential_alias}' (only 'env:NAME' aliases are "
                    "supported; ensure the environment variable is set)"
                )
                return None

        env: dict[str, str] = {**GIT_CLONE_ENV, **build_credential_env(secret)}
        if secret is not None:
            ctx.repo.write_scan_output(
                ctx.project_id, ctx.scan_id, ASKPASS_HELPER_NAME, ASKPASS_HELPER_SOURCE.encode()
            )
            work_dir = ctx.repo.scan_work_dir(ctx.project_id, ctx.scan_id)
            helper_path = work_dir / ASKPASS_HELPER_NAME
            if os.name == "nt":
                # Confirmed directly (TBD-098): a bare "<python> <script.py>" GIT_ASKPASS
                # value is not split into program+argument by Git for Windows.
                launcher = f'@"{sys.executable}" "{helper_path}" %*\r\n'
                ctx.repo.write_scan_output(
                    ctx.project_id, ctx.scan_id, ASKPASS_LAUNCHER_NAME, launcher.encode()
                )
                env["GIT_ASKPASS"] = str(work_dir / ASKPASS_LAUNCHER_NAME)
            else:
                env["GIT_ASKPASS"] = f"{sys.executable} {helper_path}"

        dest_dir = ctx.repo.scan_work_subdir(ctx.project_id, ctx.scan_id, "git_clone_repo")
        try:
            if ref and is_commit_ref(ref):
                argvs = build_commit_checkout_argvs(
                    git_executable,
                    project.repository_url,
                    dest_dir,
                    ref,
                    timeout_seconds=CLONE_TIMEOUT_SECONDS,
                )
            else:
                argvs = [
                    build_clone_argv(
                        git_executable,
                        project.repository_url,
                        dest_dir,
                        timeout_seconds=CLONE_TIMEOUT_SECONDS,
                        ref=ref,
                    )
                ]
        except GitCloneArgvError as exc:
            ctx.error(f"could not build the clone command: {exc}")
            return None
        what = f"ref {ref!r}" if ref else "the default branch"
        for argv in argvs:
            result = ctx.run_process(
                argv,
                allowed_executables=[git_executable],
                timeout=CLONE_TIMEOUT_SECONDS + 30,
                max_output_bytes=MAX_PROCESS_OUTPUT_BYTES,
                extra_env=env,
            )
            ctx.checkpoint()
            if result.timed_out:
                ctx.error(f"git did not finish within {CLONE_TIMEOUT_SECONDS}s")
                return None
            if result.exit_code != 0:
                ctx.error(
                    f"git exited with status {result.exit_code} while fetching {what}; "
                    "the ref may not exist or the host may not serve it"
                )
                return None
        return dest_dir

    def _run_secrets(
        self,
        ctx: JobContext,
        profile: RepoScanProfile,
        repo_path: Path,
        writer: RepoScanFindingWriter,
    ) -> tuple[int, list[str]]:
        findings, warnings = scan_secrets(repo_path, checkpoint=ctx.checkpoint)
        for f in findings:
            writer.write_secret(f)
        return len(findings), warnings

    def _run_sast(
        self,
        ctx: JobContext,
        profile: RepoScanProfile,
        repo_path: Path,
        writer: RepoScanFindingWriter,
    ) -> tuple[int, list[str]]:
        findings, warnings = scan_sast(
            repo_path, iac_checks=profile.iac_checks, checkpoint=ctx.checkpoint
        )
        for f in findings:
            writer.write_sast(f)
        return len(findings), warnings

    def _run_dependencies(
        self,
        ctx: JobContext,
        profile: RepoScanProfile,
        repo_path: Path,
        writer: RepoScanFindingWriter,
    ) -> tuple[int, list[str]]:
        findings, packages, warnings = scan_dependencies(
            repo_path, self.cve_catalog, checkpoint=ctx.checkpoint, advisories=self.advisories
        )
        for f in findings:
            writer.write_dependency_cve(f)
        if profile.generate_sbom:
            ctx.write_output(
                "sbom.json",
                _json(
                    {
                        "packages": [
                            {
                                "name": p.name,
                                "version": p.version,
                                "ecosystem": p.ecosystem,
                                "source_file": p.source_file,
                                "license": p.license,
                            }
                            for p in packages
                        ],
                    }
                ),
            )
        return len(findings), warnings
