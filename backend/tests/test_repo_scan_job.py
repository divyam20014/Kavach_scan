"""End-to-end repo_scan job dispatch through the real `JobManager`/`RepoScanRunner`.

Every engine (secrets, sast, dependencies) is pure Python -- no subprocess, no mocked
tool output needed at all; these tests write real fixture files into a temporary
repository directory and let the real scanners walk it. Only `git` (cloning
`repository_url`) is ever a subprocess, and only the clone-related tests below touch it.
"""

from __future__ import annotations

import json
import shutil
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from app.core.settings import RuntimeSettings
from app.jobs.manager import JobManager, StartScanRequest
from app.models.common import ScanModule, ScanState, new_id
from app.models.project import AuthorizationRecord, Project, ScanPolicy
from app.scanners.repo_scan.runner import RepoScanRunner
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
                    "CVE-2019-14234",
                    "django",
                    version,
                    "exact",
                    "==1.11.0",
                    self.catalog_id,
                    self.catalog_version,
                )
            ]
        return []


def _repo_scan_project(repo: StorageRepository, repo_path: Path):
    now = datetime.now(UTC)
    auth = AuthorizationRecord(
        organization="o",
        target_owner="t",
        authorized_by="a",
        window_start=now - timedelta(days=1),
        window_end=now + timedelta(days=5),
        attestation_event_id=new_id("event"),
    )
    policy = ScanPolicy(allowed_modules=[ScanModule.REPO_SCAN])
    return repo.create_project(
        make_project(
            authorization=auth, scan_policy=policy, repository_path=str(repo_path.resolve())
        )
    )


def _manager(
    repo: StorageRepository, settings: RuntimeSettings, runner: RepoScanRunner
) -> JobManager:
    return JobManager(repo, settings, runners={ScanModule.REPO_SCAN: runner})


def test_repo_scan_dispatches_all_three_engines_and_creates_findings(
    repo: StorageRepository,
    settings: RuntimeSettings,
    tmp_path: Path,
) -> None:
    (tmp_path / "app.py").write_text("eval(user_input)\n")
    (tmp_path / "config.py").write_text("aws_key = 'AKIAABCDEFGHIJKLMNOP'\n")
    (tmp_path / "requirements.txt").write_text("django==1.11.0\n")

    runner = RepoScanRunner(cve_catalog=FakeCatalog())
    jm = _manager(repo, settings, runner)
    project = _repo_scan_project(repo, tmp_path)
    scan, _created = jm.submit(
        project.project_id,
        StartScanRequest(
            module=ScanModule.REPO_SCAN,
            targets=["repo-scan"],
            parameters={"engines": ["secrets", "sast", "dependencies"]},
            confirmed=True,
        ),
    )
    jm.start()
    try:
        done = wait_for(repo, project.project_id, scan.scan_id, terminal, timeout=30)
    finally:
        jm.stop()

    assert done.state == ScanState.COMPLETED, (done.state, done.errors, done.warnings)
    findings = {f.category: f for f in repo.list_findings(project.project_id, limit=50).items}
    assert set(findings) == {"repo_scan_secrets", "repo_scan_sast", "repo_scan_dependency"}
    assert findings["repo_scan_sast"].rule_id == "py-eval-exec"
    assert findings["repo_scan_secrets"].rule_id == "aws-access-key-id"
    assert findings["repo_scan_dependency"].rule_id == "CVE-2019-14234"

    summary_bytes = repo.read_scan_output(
        project.project_id, scan.scan_id, "repo_scan_summary.json"
    )
    summary = json.loads(summary_bytes)
    assert summary["findings_created"] == 3
    assert set(summary["engines"]) == {"secrets", "sast", "dependencies"}


# ---------------------------------------------------------------- infrastructure-as-code


def test_repo_scan_with_iac_checks_creates_a_dockerfile_misconfig_finding(
    repo: StorageRepository,
    settings: RuntimeSettings,
    tmp_path: Path,
) -> None:
    (tmp_path / "Dockerfile").write_text("FROM python:3.12.4-slim\nRUN pip install x\n")
    runner = RepoScanRunner()
    jm = _manager(repo, settings, runner)
    project = _repo_scan_project(repo, tmp_path)
    scan, _created = jm.submit(
        project.project_id,
        StartScanRequest(
            module=ScanModule.REPO_SCAN,
            targets=["repo-scan"],
            parameters={"engines": ["sast"], "iac_checks": True},
            confirmed=True,
        ),
    )
    jm.start()
    try:
        done = wait_for(repo, project.project_id, scan.scan_id, terminal, timeout=30)
    finally:
        jm.stop()

    assert done.state == ScanState.COMPLETED, (done.state, done.errors, done.warnings)
    findings = repo.list_findings(project.project_id, limit=50).items
    assert any(f.rule_id == "iac-docker-runs-as-root" for f in findings)


def test_repo_scan_rejected_when_iac_checks_enabled_without_sast_engine(
    repo: StorageRepository, settings: RuntimeSettings, tmp_path: Path
) -> None:
    runner = RepoScanRunner()
    jm = _manager(repo, settings, runner)
    project = _repo_scan_project(repo, tmp_path)
    from app.core.errors import ValidationFailedError

    with pytest.raises(ValidationFailedError) as exc_info:
        jm.submit(
            project.project_id,
            StartScanRequest(
                module=ScanModule.REPO_SCAN,
                targets=["repo-scan"],
                parameters={"engines": ["secrets"], "iac_checks": True},
                confirmed=True,
            ),
        )
    assert any("iac_checks requires" in d.message for d in exc_info.value.details)


# ---------------------------------------------------------------- software bill of materials


def test_repo_scan_with_generate_sbom_writes_package_inventory(
    repo: StorageRepository,
    settings: RuntimeSettings,
    tmp_path: Path,
) -> None:
    (tmp_path / "requirements.txt").write_text("flask==2.1.0\n")
    runner = RepoScanRunner(cve_catalog=FakeCatalog())
    jm = _manager(repo, settings, runner)
    project = _repo_scan_project(repo, tmp_path)
    scan, _created = jm.submit(
        project.project_id,
        StartScanRequest(
            module=ScanModule.REPO_SCAN,
            targets=["repo-scan"],
            parameters={"engines": ["dependencies"], "generate_sbom": True},
            confirmed=True,
        ),
    )
    jm.start()
    try:
        done = wait_for(repo, project.project_id, scan.scan_id, terminal, timeout=30)
    finally:
        jm.stop()

    assert done.state == ScanState.COMPLETED, (done.state, done.errors, done.warnings)
    sbom = json.loads(repo.read_scan_output(project.project_id, scan.scan_id, "sbom.json"))
    assert len(sbom["packages"]) == 1
    assert sbom["packages"][0]["name"] == "flask"


def test_repo_scan_without_generate_sbom_writes_no_sbom_output(
    repo: StorageRepository,
    settings: RuntimeSettings,
    tmp_path: Path,
) -> None:
    from app.storage.errors import RecordNotFoundError

    (tmp_path / "requirements.txt").write_text("flask==2.1.0\n")
    runner = RepoScanRunner(cve_catalog=NoCveCatalog())
    jm = _manager(repo, settings, runner)
    project = _repo_scan_project(repo, tmp_path)
    scan, _created = jm.submit(
        project.project_id,
        StartScanRequest(
            module=ScanModule.REPO_SCAN,
            targets=["repo-scan"],
            parameters={"engines": ["dependencies"]},
            confirmed=True,
        ),
    )
    jm.start()
    try:
        done = wait_for(repo, project.project_id, scan.scan_id, terminal, timeout=30)
    finally:
        jm.stop()

    assert done.state in (ScanState.COMPLETED, ScanState.COMPLETED_WITH_WARNINGS)
    with pytest.raises(RecordNotFoundError):
        repo.read_scan_output(project.project_id, scan.scan_id, "sbom.json")


def test_repo_scan_rejected_when_generate_sbom_enabled_without_dependencies_engine(
    repo: StorageRepository, settings: RuntimeSettings, tmp_path: Path
) -> None:
    runner = RepoScanRunner()
    jm = _manager(repo, settings, runner)
    project = _repo_scan_project(repo, tmp_path)
    from app.core.errors import ValidationFailedError

    with pytest.raises(ValidationFailedError) as exc_info:
        jm.submit(
            project.project_id,
            StartScanRequest(
                module=ScanModule.REPO_SCAN,
                targets=["repo-scan"],
                parameters={"engines": ["secrets"], "generate_sbom": True},
                confirmed=True,
            ),
        )
    assert any("generate_sbom requires" in d.message for d in exc_info.value.details)


def test_repo_scan_fails_cleanly_when_no_repository_path_is_configured(
    repo: StorageRepository,
    settings: RuntimeSettings,
) -> None:
    now = datetime.now(UTC)
    auth = AuthorizationRecord(
        organization="o",
        target_owner="t",
        authorized_by="a",
        window_start=now - timedelta(days=1),
        window_end=now + timedelta(days=5),
        attestation_event_id=new_id("event"),
    )
    project = repo.create_project(
        make_project(
            authorization=auth, scan_policy=ScanPolicy(allowed_modules=[ScanModule.REPO_SCAN])
        )
    )
    runner = RepoScanRunner()
    jm = _manager(repo, settings, runner)
    scan, _created = jm.submit(
        project.project_id,
        StartScanRequest(
            module=ScanModule.REPO_SCAN,
            targets=["repo-scan"],
            parameters={"engines": ["secrets"]},
            confirmed=True,
        ),
    )
    jm.start()
    try:
        done = wait_for(repo, project.project_id, scan.scan_id, terminal, timeout=30)
    finally:
        jm.stop()
    assert done.state != ScanState.COMPLETED
    assert any("repository path" in e for e in done.errors)


# ---------------------------------------------------------------------------------------
# Git-clone-from-URL: job-system wiring for `repository_url`. The SSRF-guard and
# unresolved-credential cases need no real git binary or network access (both fail before
# any clone is attempted); the successful-clone case needs a real `git` binary and real
# network access to GitHub's own tiny public demo repo (`octocat/Hello-World`, never a
# scan target).


def _repo_url_project(repo: StorageRepository, **overrides: object) -> Project:
    now = datetime.now(UTC)
    auth = AuthorizationRecord(
        organization="o",
        target_owner="t",
        authorized_by="a",
        window_start=now - timedelta(days=1),
        window_end=now + timedelta(days=5),
        attestation_event_id=new_id("event"),
    )
    policy = ScanPolicy(allowed_modules=[ScanModule.REPO_SCAN])
    return repo.create_project(
        make_project(authorization=auth, scan_policy=policy, **overrides)  # type: ignore[arg-type]
    )


def test_repo_scan_fails_cleanly_when_the_repository_url_resolves_to_a_blocked_host(
    repo: StorageRepository, settings: RuntimeSettings
) -> None:
    project = _repo_url_project(repo, repository_url="https://localhost/x/y.git")
    runner = RepoScanRunner(git_availability=lambda: sys.executable)
    jm = _manager(repo, settings, runner)
    scan, _created = jm.submit(
        project.project_id,
        StartScanRequest(
            module=ScanModule.REPO_SCAN,
            targets=["repo-scan"],
            parameters={"engines": ["secrets"]},
            confirmed=True,
        ),
    )
    jm.start()
    try:
        done = wait_for(repo, project.project_id, scan.scan_id, terminal, timeout=30)
    finally:
        jm.stop()
    assert done.state != ScanState.COMPLETED
    assert any("blocked" in e for e in done.errors)


def test_repo_scan_fails_cleanly_when_git_is_not_available(
    repo: StorageRepository, settings: RuntimeSettings
) -> None:
    project = _repo_url_project(repo, repository_url="https://github.com/octocat/Hello-World.git")
    runner = RepoScanRunner(git_availability=lambda: "")
    jm = _manager(repo, settings, runner)
    scan, _created = jm.submit(
        project.project_id,
        StartScanRequest(
            module=ScanModule.REPO_SCAN,
            targets=["repo-scan"],
            parameters={"engines": ["secrets"]},
            confirmed=True,
        ),
    )
    jm.start()
    try:
        done = wait_for(repo, project.project_id, scan.scan_id, terminal, timeout=30)
    finally:
        jm.stop()
    assert done.state != ScanState.COMPLETED
    assert any("git is not available" in e for e in done.errors)


def test_repo_scan_fails_cleanly_when_the_credential_alias_cannot_be_resolved(
    repo: StorageRepository, settings: RuntimeSettings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("KAVACH_TEST_PHASE5_MISSING_TOKEN", raising=False)
    project = _repo_url_project(
        repo,
        repository_url="https://github.com/octocat/Hello-World.git",
        repository_credential_alias="env:KAVACH_TEST_PHASE5_MISSING_TOKEN",
    )
    runner = RepoScanRunner(git_availability=lambda: sys.executable)
    jm = _manager(repo, settings, runner)
    scan, _created = jm.submit(
        project.project_id,
        StartScanRequest(
            module=ScanModule.REPO_SCAN,
            targets=["repo-scan"],
            parameters={"engines": ["secrets"]},
            confirmed=True,
        ),
    )
    jm.start()
    try:
        done = wait_for(repo, project.project_id, scan.scan_id, terminal, timeout=30)
    finally:
        jm.stop()
    assert done.state != ScanState.COMPLETED
    assert any("could not resolve credential alias" in e for e in done.errors)


@pytest.mark.skipif(shutil.which("git") is None, reason="git binary not available")
def test_repo_scan_clones_a_real_public_repository_and_scans_it(
    repo: StorageRepository, settings: RuntimeSettings
) -> None:
    """The one real, network-touching test in this file: proves the SSRF guard, the
    (absent-credential) env wiring, and `build_clone_argv` all work together against a
    real `git clone` of GitHub's own tiny public demo repo, with the cloned tree actually
    scanned by the real (pure-Python) engines afterward."""
    project = _repo_url_project(repo, repository_url="https://github.com/octocat/Hello-World.git")
    runner = RepoScanRunner(git_availability=lambda: shutil.which("git"))
    jm = _manager(repo, settings, runner)
    scan, _created = jm.submit(
        project.project_id,
        StartScanRequest(
            module=ScanModule.REPO_SCAN,
            targets=["repo-scan"],
            parameters={"engines": ["secrets"]},
            confirmed=True,
        ),
    )
    jm.start()
    try:
        done = wait_for(repo, project.project_id, scan.scan_id, terminal, timeout=60)
    finally:
        jm.stop()

    assert done.state == ScanState.COMPLETED, (done.state, done.errors, done.warnings)
    cloned = repo.scan_work_subdir(project.project_id, scan.scan_id, "git_clone_repo")
    assert (cloned / "README").is_file() or (cloned / "README.md").is_file()


@pytest.mark.skipif(shutil.which("git") is None, reason="git binary not available")
def test_repo_scan_writes_the_askpass_helper_when_a_credential_alias_is_configured(
    repo: StorageRepository, settings: RuntimeSettings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Proves the production code path actually writes the askpass helper (and, on
    Windows, its launcher) into the scan's own work directory with the expected content,
    through the storage layer, before the clone attempt."""
    monkeypatch.setenv("KAVACH_TEST_PHASE5_REAL_TOKEN", "does-not-need-to-be-a-real-secret")
    project = _repo_url_project(
        repo,
        repository_url="https://github.com/octocat/Hello-World.git",
        repository_credential_alias="env:KAVACH_TEST_PHASE5_REAL_TOKEN",
    )
    runner = RepoScanRunner(git_availability=lambda: shutil.which("git"))
    jm = _manager(repo, settings, runner)
    scan, _created = jm.submit(
        project.project_id,
        StartScanRequest(
            module=ScanModule.REPO_SCAN,
            targets=["repo-scan"],
            parameters={"engines": ["secrets"]},
            confirmed=True,
        ),
    )
    jm.start()
    try:
        done = wait_for(repo, project.project_id, scan.scan_id, terminal, timeout=60)
    finally:
        jm.stop()

    assert done.state == ScanState.COMPLETED, (done.state, done.errors, done.warnings)
    work_dir = repo.scan_work_dir(project.project_id, scan.scan_id)
    helper = (work_dir / "git_askpass_helper.py").read_text("utf-8")
    assert "KAVACH_GIT_CREDENTIAL" in helper
    # the real secret is never written into the helper's own (fixed) source text
    assert "does-not-need-to-be-a-real-secret" not in helper
    if sys.platform.startswith("win"):
        launcher = (work_dir / "git_askpass_helper.cmd").read_text("utf-8")
        assert "git_askpass_helper.py" in launcher
        assert "does-not-need-to-be-a-real-secret" not in launcher


def test_repo_scan_job_reports_snapshot_findings_with_real_severity(
    repo: StorageRepository, settings: RuntimeSettings, tmp_path: Path
) -> None:
    import dataclasses

    from app.advisory.store import AdvisoryStore
    from tests.advisory_helpers import advisory, make_snapshot, pkg, trust, zip_dir

    repo_dir = tmp_path / "scanned"
    repo_dir.mkdir()
    (repo_dir / "requirements.txt").write_text("django==3.2.10\n")
    adv = dataclasses.replace(
        advisory("GHSA-django-1", pkg("PyPI", "django", "3.2", "3.2.20")),
        severity="high",
        cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    )
    snap, public = make_snapshot(tmp_path / "snap", [adv])
    keys = trust(tmp_path / "keys" / "trusted.txt", public)
    store = AdvisoryStore(repo.root)
    store.install(zip_dir(snap, tmp_path / "snap.zip"), keys)

    jm = _manager(repo, settings, RepoScanRunner(advisories=store))
    project = _repo_scan_project(repo, repo_dir)
    scan, _ = jm.submit(
        project.project_id,
        StartScanRequest(
            module=ScanModule.REPO_SCAN,
            targets=["repo-scan"],
            parameters={"engines": ["dependencies"]},
            confirmed=True,
        ),
    )
    jm.start()
    try:
        done = wait_for(repo, project.project_id, scan.scan_id, terminal, timeout=30)
    finally:
        jm.stop()
    assert done.state == ScanState.COMPLETED, (done.state, done.errors)
    (finding,) = repo.list_findings(project.project_id, limit=10).items
    assert finding.rule_id == "CVE-2099-0001" and finding.severity.value == "high"
