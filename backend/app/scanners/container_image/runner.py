"""Container image scan job runner (module `container_image`).

Safety properties:
- every subprocess call (`docker create`/`docker export`/`docker rm`) goes through
  `ctx.run_process` (the same cancellation/timeout/deadline-aware wrapper every other
  runner in this project uses);
- the image must already be present on the local Docker daemon -- `docker create` fails
  cleanly and immediately for an absent image, never falling back to a registry pull (see
  `image_export.py`'s own docstring);
- only a small, bounded set of dependency-manifest files is ever extracted from the
  image's exported filesystem (`image_export.extract_manifest_files`) -- the full
  (potentially multi-gigabyte) filesystem is never written to disk;
- `docker rm -f` always runs in a `finally` block, so a stopped container is never left
  behind even if an earlier step failed or the job was cancelled;
- `targets` carries no real meaning for this module (the real "target" is the operator-
  supplied `image` parameter, not a URL) -- `check_targets` accepts a single placeholder,
  the same pattern `app/scanners/repo_scan/runner.py` already uses for its own non-URL
  target shape.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from app.core.redaction import redact
from app.jobs.context import JobContext, RunResult
from app.models.project import ScanPolicy
from app.scanners.container_image.findings import ContainerImageFindingWriter
from app.scanners.container_image.image_export import (
    ImageExportError,
    build_create_argv,
    build_export_argv,
    build_remove_argv,
    extract_manifest_files,
    parse_container_id,
)
from app.scanners.container_image.profile import build_profile, validate_parameters
from app.scanners.repo_scan.dependency_scanner import DependencyFinding
from app.scanners.repo_scan.manifest_parsers import MANIFEST_PARSERS, ManifestPackage
from app.scanners.webapp.components import CveCatalog, NoCveCatalog
from app.scope.engine import ScopePolicy

MAX_PROCESS_OUTPUT_BYTES = 16 * 1024
MAX_EXPORT_OUTPUT_BYTES = 16 * 1024  # docker export -o writes to a file, stdout stays tiny
OUTPUT_MAX_ITEMS = 2000


def _json(data: Any) -> bytes:
    safe = redact(json.loads(json.dumps(data, default=str)), max_items=OUTPUT_MAX_ITEMS)
    return json.dumps(safe, indent=2, ensure_ascii=False).encode("utf-8")


@dataclass
class ContainerImageRunner:
    name: str = "container_image"
    docker_availability: Callable[[], str] = field(default=lambda: "")
    cve_catalog: CveCatalog = field(default_factory=NoCveCatalog)

    def check_targets(
        self, targets: list[str], policy: ScopePolicy
    ) -> tuple[list[str], list[tuple[int, str]]]:
        # Container image scans do not take URL targets; the real target is the operator's
        # own `image` parameter (see module docstring).
        return (list(targets) or ["container-image-scan"]), []

    def validate_parameters(self, params: dict[str, Any], policy: ScanPolicy) -> list[str]:
        errors = validate_parameters(params, policy)
        if errors:
            return errors
        if not self.docker_availability():
            errors.append("docker is not available (not installed or not configured)")
        return errors

    # ------------------------------------------------------------------ run

    def run(self, ctx: JobContext) -> RunResult:
        profile = build_profile(dict(ctx.scan.parameters))
        ctx.write_output("profile.json", _json(profile.model_dump(mode="json")))
        ctx.emit("profile", f"container image scan profile: image={profile.image}")

        executable = self.docker_availability()
        if not executable:
            ctx.error("docker is not available (not installed or not configured)")
            return RunResult(failed=True, errors=["docker not available"])

        timeout_seconds = profile.timeout_minutes * 60
        container_id: str | None = None
        try:
            ctx.stage("creating container", 10)
            create_result = ctx.run_process(
                build_create_argv(executable, profile.image),
                allowed_executables=[executable],
                timeout=timeout_seconds,
                max_output_bytes=MAX_PROCESS_OUTPUT_BYTES,
            )
            ctx.checkpoint()
            if create_result.timed_out:
                ctx.error(f"docker create did not finish within {timeout_seconds}s")
                return RunResult(failed=True, errors=["docker create timed out"])
            if create_result.exit_code != 0:
                ctx.error(
                    f"docker create exited with status {create_result.exit_code}; is the "
                    "image present on the local Docker daemon?"
                )
                return RunResult(failed=True, errors=["image not found on the local daemon"])
            try:
                container_id = parse_container_id(create_result.stdout)
            except ImageExportError as exc:
                ctx.error(str(exc))
                return RunResult(failed=True, errors=[str(exc)])

            ctx.stage("exporting filesystem", 30)
            export_dir = ctx.repo.scan_work_subdir(ctx.project_id, ctx.scan_id, "image_export")
            tar_path = export_dir / "image.tar"
            export_result = ctx.run_process(
                build_export_argv(executable, container_id, tar_path),
                allowed_executables=[executable],
                timeout=timeout_seconds,
                max_output_bytes=MAX_EXPORT_OUTPUT_BYTES,
            )
            ctx.checkpoint()
            if export_result.timed_out:
                ctx.error(f"docker export did not finish within {timeout_seconds}s")
                return RunResult(failed=True, errors=["docker export timed out"])
            if export_result.exit_code != 0:
                ctx.error(f"docker export exited with status {export_result.exit_code}")
                return RunResult(failed=True, errors=["docker export failed"])

            ctx.stage("scanning dependencies", 60)
            scratch_dir = ctx.repo.scan_work_subdir(ctx.project_id, ctx.scan_id, "manifests")
            try:
                extracted, extract_warnings = extract_manifest_files(tar_path, scratch_dir)
            except ImageExportError as exc:
                ctx.error(str(exc))
                return RunResult(failed=True, errors=[str(exc)])
            for w in extract_warnings:
                ctx.warn(w)

            packages: list[ManifestPackage] = []
            parse_warnings: list[str] = []
            for item in extracted:
                ctx.checkpoint()
                basename = item.local_path.name
                parser = MANIFEST_PARSERS[basename]
                found, warnings = parser(item.local_path, item.in_image_path)
                packages.extend(found)
                parse_warnings.extend(warnings)
            for w in parse_warnings:
                ctx.warn(w)

            findings: list[DependencyFinding] = []
            if self.cve_catalog.available:
                for pkg in packages:
                    ctx.checkpoint()
                    for m in self.cve_catalog.match(pkg.name, pkg.version):
                        findings.append(
                            DependencyFinding(
                                cve_id=m.cve_id,
                                pkg_name=pkg.name,
                                pkg_version=pkg.version,
                                ecosystem=pkg.ecosystem,
                                source_file=pkg.source_file,
                                affected_range=m.affected_range,
                                match_kind=m.match,
                                catalog_id=m.catalog_id,
                                catalog_version=m.catalog_version,
                                catalog_date=m.catalog_date,
                                references=tuple(m.references),
                            )
                        )
            else:
                ctx.warn(
                    getattr(
                        self.cve_catalog,
                        "reason",
                        "No local CVE catalog has been imported; dependency CVE matching "
                        "was not performed.",
                    )
                )

            writer = ContainerImageFindingWriter(ctx.repo, ctx.project_id, ctx.scan_id)
            for f in findings:
                writer.write_dependency_cve(f, image=profile.image)

            ctx.stage("findings", 90)
            ctx.write_output(
                "container_image_summary.json",
                _json(
                    {
                        "image": profile.image,
                        "manifest_files_found": len(extracted),
                        "packages_found": len(packages),
                        "findings_total": len(findings),
                        "findings_created": len(writer.created),
                        "findings_reobserved": len(writer.reobserved),
                        "os_packages_covered": False,
                        "limitations": profile.limitations,
                    }
                ),
            )
            return RunResult()
        finally:
            if container_id:
                try:
                    ctx.run_process(
                        build_remove_argv(executable, container_id),
                        allowed_executables=[executable],
                        timeout=30,
                        max_output_bytes=MAX_PROCESS_OUTPUT_BYTES,
                    )
                except Exception:  # noqa: BLE001 - best-effort cleanup must never mask the real error
                    ctx.warn(f"could not remove temporary container {container_id}")
