"""CodeGuard through the real JobManager: findings, evidence outputs, partial failure, reopen, safety."""

from __future__ import annotations

import json
import subprocess
import textwrap
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from app.codeguard import engine
from app.codeguard.runner import CodeGuardRunner
from app.core.errors import ValidationFailedError
from app.core.settings import RuntimeSettings
from app.jobs.manager import JobManager, StartScanRequest
from app.models.common import AnalystStatus, ScanModule, ScanState, new_id
from app.models.project import AuthorizationRecord, ScanPolicy
from app.scanners.repo_scan.availability import find_tool
from app.storage.repository import StorageRepository
from tests.conftest import make_project
from tests.jobhelpers import terminal, wait_for

AWS = "AKIA" + "IOSFODNN7EXAMPLQ"
APP = textwrap.dedent('''
    from fastapi import FastAPI
    import subprocess
    app = FastAPI()
    @app.get("/netcheck")
    def netcheck(host: str):
        subprocess.run("ping -c1 " + host, shell=True)
''')


def make_project_for(repo: StorageRepository, path: Path):
    now = datetime.now(UTC)
    auth = AuthorizationRecord(organization="o", target_owner="t", authorized_by="a", window_start=now - timedelta(days=1),
                               window_end=now + timedelta(days=5), attestation_event_id=new_id("event"))
    return repo.create_project(make_project(authorization=auth, scan_policy=ScanPolicy(allowed_modules=[ScanModule.CODEGUARD]),
                                            repository_path=str(path.resolve())))


def run_job(repo, settings, project, params=None, runner=None):
    jm = JobManager(repo, settings, runners={ScanModule.CODEGUARD: runner or CodeGuardRunner()})
    scan, _ = jm.submit(project.project_id, StartScanRequest(module=ScanModule.CODEGUARD, targets=["codeguard"],
                                                             parameters=params or {}, confirmed=True))
    jm.start()
    try:
        return wait_for(repo, project.project_id, scan.scan_id, terminal, timeout=60)
    finally:
        jm.stop()


def test_codeguard_job_creates_findings_and_evidence_outputs(repo: StorageRepository, settings: RuntimeSettings, tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(APP, encoding="utf-8")
    (tmp_path / "conf.py").write_text(f'aws_access_key_id = "{AWS}"\n', encoding="utf-8")
    project = make_project_for(repo, tmp_path)
    done = run_job(repo, settings, project, {"engines": ["injection", "api_security", "authentication", "secrets"]})
    assert done.state in (ScanState.COMPLETED, ScanState.COMPLETED_WITH_WARNINGS), (done.state, done.errors, done.warnings)

    findings = repo.list_findings(project.project_id, limit=100).items
    cats = {f.category for f in findings}
    assert {"codeguard_injection", "codeguard_secrets"} <= cats
    cmdi = next(f for f in findings if f.rule_id == "CG-PY-CMDI")
    assert "Evidence path" in cmdi.technical_detail and "[source]" in cmdi.technical_detail and "[sink]" in cmdi.technical_detail
    assert 78 in cmdi.cwe_ids and cmdi.confidence.value != "confirmed"
    stored = json.dumps([f.model_dump(mode="json") for f in findings])
    assert AWS not in stored

    out = lambda n: json.loads(repo.read_scan_output(project.project_id, done.scan_id, n))  # noqa: E731
    summary = out("codeguard_summary.json")
    assert summary["engine_version"] and summary["rule_catalog"] and summary["failed_engines"] == []
    assert {e["name"] for e in summary["engines"]} == {"injection", "api_security", "authentication", "secrets"}
    assert any(e["path"] == "/netcheck" for e in out("codeguard_api_inventory.json")["endpoints"])
    assert out("codeguard_coverage.json")["languages"]["python"]["files"] == 2
    assert AWS not in repo.read_scan_output(project.project_id, done.scan_id, "codeguard_findings.json").decode()


def test_failed_engine_makes_scan_completed_with_warnings(repo, settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "app.py").write_text(APP, encoding="utf-8")

    def boom(ctx, st):
        raise RuntimeError("synthetic engine crash")

    monkeypatch.setitem(engine.RUNNERS, "secrets", boom)
    project = make_project_for(repo, tmp_path)
    done = run_job(repo, settings, project, {"engines": ["injection", "secrets"]})
    assert done.state == ScanState.COMPLETED_WITH_WARNINGS
    assert any("did not complete" in w for w in done.warnings), done.warnings
    summary = json.loads(repo.read_scan_output(project.project_id, done.scan_id, "codeguard_summary.json"))
    assert summary["failed_engines"] == ["secrets"] and summary["completeness"] == "partial"


def test_rescan_is_idempotent_and_reopens_fixed_findings(repo, settings, tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(APP, encoding="utf-8")
    project = make_project_for(repo, tmp_path)
    run_job(repo, settings, project, {"engines": ["injection"]})
    first = repo.list_findings(project.project_id, limit=50).items
    assert len(first) == 1
    fid = first[0].finding_id
    repo.update_finding(project.project_id, fid, lambda f: f.model_copy(update={"analyst_status": AnalystStatus.FIXED}))
    run_job(repo, settings, project, {"engines": ["injection"]})
    again = repo.list_findings(project.project_id, limit=50).items
    assert len(again) == 1 and again[0].finding_id == fid  # stable fingerprint -> same record
    assert again[0].analyst_status == AnalystStatus.RETEST_NEEDED  # reopened
    assert any("REOPENED" in d.note for d in again[0].dedup_history)


def test_false_positive_decision_survives_rescan(repo, settings, tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(APP, encoding="utf-8")
    project = make_project_for(repo, tmp_path)
    run_job(repo, settings, project, {"engines": ["injection"]})
    fid = repo.list_findings(project.project_id, limit=5).items[0].finding_id
    repo.update_finding(project.project_id, fid, lambda f: f.model_copy(update={"analyst_status": AnalystStatus.FALSE_POSITIVE}))
    run_job(repo, settings, project, {"engines": ["injection"]})
    assert repo.get_finding(project.project_id, fid).analyst_status == AnalystStatus.FALSE_POSITIVE


def test_exclusions_and_disabled_rules_are_honoured(repo, settings, tmp_path: Path) -> None:
    (tmp_path / "vendor_like").mkdir()
    (tmp_path / "vendor_like" / "x.py").write_text(APP, encoding="utf-8")
    (tmp_path / "ok.py").write_text("x = 1\n", encoding="utf-8")
    project = make_project_for(repo, tmp_path)
    done = run_job(repo, settings, project, {"engines": ["injection"], "exclude_paths": ["vendor_like/*"]})
    assert repo.list_findings(project.project_id, limit=10).items == []
    cov = json.loads(repo.read_scan_output(project.project_id, done.scan_id, "codeguard_coverage.json"))
    assert any("excluded" in s for s in cov["skipped"])


@pytest.mark.parametrize("params", [{"engines": ["nope"]}, {"engines": []}, {"bogus": 1}, {"exclude_paths": ["../etc"]},
                                    {"disabled_rules": ["CG-NOPE-001"]}, {"include_git_history": "yes"}])
def test_invalid_parameters_rejected_before_start(repo, settings, tmp_path: Path, params) -> None:
    project = make_project_for(repo, tmp_path)
    jm = JobManager(repo, settings, runners={ScanModule.CODEGUARD: CodeGuardRunner()})
    with pytest.raises(ValidationFailedError):
        jm.submit(project.project_id, StartScanRequest(module=ScanModule.CODEGUARD, targets=["codeguard"], parameters=params, confirmed=True))


def test_module_must_be_allowed_by_project_policy(repo, settings, tmp_path: Path) -> None:
    now = datetime.now(UTC)
    auth = AuthorizationRecord(organization="o", target_owner="t", authorized_by="a", window_start=now - timedelta(days=1),
                               window_end=now + timedelta(days=5), attestation_event_id=new_id("event"))
    project = repo.create_project(make_project(authorization=auth, scan_policy=ScanPolicy(allowed_modules=[ScanModule.REPO_SCAN]),
                                               repository_path=str(tmp_path)))
    jm = JobManager(repo, settings, runners={ScanModule.CODEGUARD: CodeGuardRunner()})
    from app.jobs.manager import JobRejectedError
    with pytest.raises(JobRejectedError):
        jm.submit(project.project_id, StartScanRequest(module=ScanModule.CODEGUARD, targets=["codeguard"], confirmed=True))


@pytest.mark.skipif(not find_tool("", ["git"]), reason="git not installed")
def test_git_history_through_job_finds_removed_credential(repo, settings, tmp_path: Path) -> None:
    git = find_tool("", ["git"])
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.invalid", "PATH": __import__("os").environ.get("PATH", ""),
           "SystemRoot": __import__("os").environ.get("SystemRoot", "")}

    def g(*a: str) -> None:
        subprocess.run([git, "-c", "commit.gpgsign=false", *a], cwd=tmp_path, env=env, check=True, capture_output=True)

    g("init", "-q")
    (tmp_path / "conf.py").write_text(f'KEY = "{AWS}"\n', encoding="utf-8")
    g("add", ".")
    g("commit", "-q", "-m", "add config")
    (tmp_path / "conf.py").write_text('import os\nKEY = os.environ["KEY"]\n', encoding="utf-8")
    g("commit", "-qam", "use env")
    project = make_project_for(repo, tmp_path)
    done = run_job(repo, settings, project, {"engines": ["secrets", "git_history"]},
                   runner=CodeGuardRunner(git_availability=lambda: git))
    findings = repo.list_findings(project.project_id, limit=20).items
    hist = [f for f in findings if f.rule_id == "CG-GIT-001"]
    assert hist, (done.state, done.warnings, [f.rule_id for f in findings])
    assert "still_in_head: false" in hist[0].technical_detail
    assert not any(f.rule_id.startswith("CG-SEC") for f in findings)  # working tree is clean
    assert AWS not in json.dumps([f.model_dump(mode="json") for f in findings])
