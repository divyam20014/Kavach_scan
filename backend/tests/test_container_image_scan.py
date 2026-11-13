"""Container image dependency scanner (module `container_image`). Every `docker`
subprocess call is mocked (no real Docker daemon is required to run the suite) by
monkeypatching the argv builders, the same pattern this test file already used for the
tool it replaced; every other line of code -- process dispatch, tar scanning, manifest
parsing, CVE matching, and finding creation -- is real.
"""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from app.core.settings import RuntimeSettings
from app.jobs.manager import JobManager, StartScanRequest
from app.models.common import ScanModule, ScanState, new_id
from app.models.project import AuthorizationRecord, ScanPolicy
from app.scanners.container_image.image_export import (
    ImageExportError,
    extract_manifest_files,
    parse_container_id,
)
from app.scanners.container_image.profile import IMAGE_REF_PATTERN, validate_parameters
from app.scanners.container_image.runner import ContainerImageRunner
from app.scanners.webapp.components import CveMatch, NoCveCatalog
from app.storage.repository import StorageRepository
from tests.conftest import make_project
from tests.jobhelpers import terminal, wait_for


class FakeCatalog:
    catalog_id = "local-test"
    catalog_version = "2026.10"
    updated_at = "2026-10-01"
    stale = False

    @property
    def available(self) -> bool:
        return True

    def match(self, product: str, version: str) -> list[CveMatch]:
        if product.lower() == "django" and version == "1.11.0":
            return [
                CveMatch(
                    "CVE-2024-99999",
                    "django",
                    version,
                    "exact",
                    "==1.11.0",
                    self.catalog_id,
                    self.catalog_version,
                )
            ]
        return []


def _project(repo: StorageRepository, **policy_overrides: object):
    now = datetime.now(UTC)
    auth = AuthorizationRecord(
        organization="o",
        target_owner="t",
        authorized_by="a",
        window_start=now - timedelta(days=1),
        window_end=now + timedelta(days=5),
        attestation_event_id=new_id("event"),
    )
    policy = ScanPolicy(allowed_modules=[ScanModule.CONTAINER_IMAGE], **policy_overrides)
    return repo.create_project(make_project(authorization=auth, scan_policy=policy))


def _manager(
    repo: StorageRepository, settings: RuntimeSettings, runner: ContainerImageRunner
) -> JobManager:
    return JobManager(repo, settings, runners={ScanModule.CONTAINER_IMAGE: runner})


# ---------------------------------------------------------------------- parameter validation


def test_image_is_required() -> None:
    errors = validate_parameters({}, ScanPolicy())
    assert any("image is required" in e for e in errors)


@pytest.mark.parametrize(
    "image",
    [
        "alpine:3.18",
        "alpine",
        "library/alpine:3.18",
        "myregistry.local:5000/team/app:1.2.3",
        "app@sha256:" + "a" * 64,
        "ALPINE",  # uppercase repo components are rejected (Docker itself lowercases these)
        "alpine:3.18; rm -rf /",
        "../../etc/passwd",
        "alpine:" + "x" * 200,  # tag too long
    ],
)
def test_image_reference_validation_matches_the_pattern_directly(image: str) -> None:
    errors = validate_parameters({"image": image}, ScanPolicy())
    matched = bool(IMAGE_REF_PATTERN.match(image)) and len(image) <= 255
    assert (not errors) == matched, (image, errors)


def test_unknown_parameter_is_rejected() -> None:
    errors = validate_parameters({"image": "alpine:3.18", "bogus": True}, ScanPolicy())
    assert any("unknown parameter" in e for e in errors)


def test_timeout_minutes_out_of_range_is_rejected() -> None:
    errors = validate_parameters({"image": "alpine:3.18", "timeout_minutes": 999}, ScanPolicy())
    assert any("timeout_minutes" in e for e in errors)


# ---------------------------------------------------------------------- image_export helpers


def test_parse_container_id_accepts_a_real_looking_id() -> None:
    assert parse_container_id(b"a1b2c3d4e5f6a1b2c3d4e5f6\n") == "a1b2c3d4e5f6a1b2c3d4e5f6"


def test_parse_container_id_rejects_garbage_output() -> None:
    with pytest.raises(ImageExportError):
        parse_container_id(b"Error: no such image\n")


def test_extract_manifest_files_reads_only_known_manifest_names(tmp_path: Path) -> None:
    import tarfile

    tar_path = tmp_path / "image.tar"
    with tarfile.open(tar_path, "w") as tar:
        for name, data in (
            ("app/requirements.txt", b"django==1.11.0\n"),
            ("app/random-binary.so", b"\x00\x01\x02"),
        ):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            import io

            tar.addfile(info, io.BytesIO(data))
    extracted, warnings = extract_manifest_files(tar_path, tmp_path / "scratch")
    assert warnings == []
    assert len(extracted) == 1
    assert extracted[0].in_image_path == "app/requirements.txt"
    assert extracted[0].local_path.read_text() == "django==1.11.0\n"


# ---------------------------------------------------------------------- end-to-end job

_CREATE_SCRIPT = "print('a' * 64)"
_EXPORT_SCRIPT = (
    "import sys, tarfile, io\n"
    "path = sys.argv[1]\n"
    "data = b'django==1.11.0\\n'\n"
    "with tarfile.open(path, 'w') as tar:\n"
    "    info = tarfile.TarInfo(name='app/requirements.txt')\n"
    "    info.size = len(data)\n"
    "    tar.addfile(info, io.BytesIO(data))\n"
)


def _patch_docker_argv(mp: pytest.MonkeyPatch, *, export_script: str = _EXPORT_SCRIPT) -> None:
    import app.scanners.container_image.runner as runner_mod

    mp.setattr(
        runner_mod, "build_create_argv", lambda executable, image: [sys.executable, "-c", _CREATE_SCRIPT]
    )
    mp.setattr(
        runner_mod,
        "build_export_argv",
        lambda executable, container_id, output_path: [
            sys.executable,
            "-c",
            export_script,
            str(output_path),
        ],
    )
    mp.setattr(
        runner_mod,
        "build_remove_argv",
        lambda executable, container_id: [sys.executable, "-c", "pass"],
    )


def test_container_image_scan_creates_a_finding_from_an_exported_manifest(
    repo: StorageRepository, settings: RuntimeSettings
) -> None:
    runner = ContainerImageRunner(
        docker_availability=lambda: sys.executable,
        cve_catalog=FakeCatalog(),
    )
    jm = _manager(repo, settings, runner)
    project = _project(repo)
    scan, _created = jm.submit(
        project.project_id,
        StartScanRequest(
            module=ScanModule.CONTAINER_IMAGE,
            targets=["container-image-scan"],
            parameters={"image": "alpine:3.18"},
            confirmed=True,
        ),
    )

    mp = pytest.MonkeyPatch()
    _patch_docker_argv(mp)
    try:
        jm.start()
        try:
            done = wait_for(repo, project.project_id, scan.scan_id, terminal, timeout=30)
        finally:
            jm.stop()
    finally:
        mp.undo()

    assert done.state == ScanState.COMPLETED, (done.state, done.errors, done.warnings)
    findings = repo.list_findings(project.project_id, limit=50).items
    assert len(findings) == 1
    finding = findings[0]
    assert finding.category == "container_image_dependency"
    assert finding.rule_id == "CVE-2024-99999"
    assert finding.component == "django@1.11.0"
    assert "alpine:3.18" in finding.technical_detail
    summary = json.loads(
        repo.read_scan_output(project.project_id, scan.scan_id, "container_image_summary.json")
    )
    assert summary["image"] == "alpine:3.18"
    assert summary["findings_created"] == 1
    assert summary["os_packages_covered"] is False


def test_container_image_scan_rejected_when_docker_not_available(
    repo: StorageRepository, settings: RuntimeSettings
) -> None:
    runner = ContainerImageRunner(docker_availability=lambda: "", cve_catalog=NoCveCatalog())
    jm = _manager(repo, settings, runner)
    project = _project(repo)
    from app.core.errors import ValidationFailedError

    with pytest.raises(ValidationFailedError):
        jm.submit(
            project.project_id,
            StartScanRequest(
                module=ScanModule.CONTAINER_IMAGE,
                targets=["container-image-scan"],
                parameters={"image": "alpine:3.18"},
                confirmed=True,
            ),
        )


def test_container_image_scan_fails_cleanly_when_the_image_is_not_present_locally(
    repo: StorageRepository, settings: RuntimeSettings
) -> None:
    runner = ContainerImageRunner(
        docker_availability=lambda: sys.executable,
        cve_catalog=NoCveCatalog(),
    )
    jm = _manager(repo, settings, runner)
    project = _project(repo)
    scan, _created = jm.submit(
        project.project_id,
        StartScanRequest(
            module=ScanModule.CONTAINER_IMAGE,
            targets=["container-image-scan"],
            parameters={"image": "this-image-does-not-exist-locally:999"},
            confirmed=True,
        ),
    )

    mp = pytest.MonkeyPatch()
    import app.scanners.container_image.runner as runner_mod

    mp.setattr(
        runner_mod,
        "build_create_argv",
        lambda executable, image: [sys.executable, "-c", "import sys; sys.exit(1)"],
    )
    try:
        jm.start()
        try:
            done = wait_for(repo, project.project_id, scan.scan_id, terminal, timeout=30)
        finally:
            jm.stop()
    finally:
        mp.undo()

    assert done.state == ScanState.FAILED
    assert repo.list_findings(project.project_id, limit=50).items == []


def test_container_image_scan_with_no_catalog_still_reports_packages_found(
    repo: StorageRepository, settings: RuntimeSettings
) -> None:
    runner = ContainerImageRunner(
        docker_availability=lambda: sys.executable,
        cve_catalog=NoCveCatalog(),
    )
    jm = _manager(repo, settings, runner)
    project = _project(repo)
    scan, _created = jm.submit(
        project.project_id,
        StartScanRequest(
            module=ScanModule.CONTAINER_IMAGE,
            targets=["container-image-scan"],
            parameters={"image": "alpine:3.18"},
            confirmed=True,
        ),
    )

    mp = pytest.MonkeyPatch()
    _patch_docker_argv(mp)
    try:
        jm.start()
        try:
            done = wait_for(repo, project.project_id, scan.scan_id, terminal, timeout=30)
        finally:
            jm.stop()
    finally:
        mp.undo()

    # No catalog imported -> a disclosed warning, not a silent pass; the job still
    # completes (with the warning surfaced), it does not fail.
    assert done.state == ScanState.COMPLETED_WITH_WARNINGS
    summary = json.loads(
        repo.read_scan_output(project.project_id, scan.scan_id, "container_image_summary.json")
    )
    assert summary["packages_found"] == 1
    assert summary["findings_created"] == 0
