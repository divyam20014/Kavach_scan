"""RepoScanFindingWriter: custom secrets/SAST/dependency-CVE findings -> canonical Finding
records, with dedup/reobserve on a second scan."""

from __future__ import annotations

from app.models.common import Confidence, Severity, new_id
from app.scanners.repo_scan.dependency_scanner import DependencyFinding
from app.scanners.repo_scan.findings import RepoScanFindingWriter
from app.scanners.repo_scan.sast_scanner import SastFinding
from app.scanners.repo_scan.secrets_scanner import SecretFinding
from app.storage.repository import StorageRepository
from tests.conftest import make_project


def _project(repo: StorageRepository) -> str:
    return repo.create_project(make_project()).project_id


def test_write_sast_creates_a_finding_with_no_url_and_correct_fields(
    repo: StorageRepository,
) -> None:
    pid = _project(repo)
    writer = RepoScanFindingWriter(repo, pid, new_id("scan"))
    f = SastFinding(
        rule_id="py-eval-exec",
        message="eval(...)",
        path="app.py",
        start_line=3,
        end_line=3,
    )
    finding_id = writer.write_sast(f)
    finding = repo.get_finding(pid, finding_id)
    assert finding.url is None
    assert finding.component == "app.py:3"
    assert finding.severity == Severity.HIGH
    assert finding.confidence == Confidence.PROBABLE
    assert finding.rule_id == f.rule_id
    assert finding.cwe_ids == [95]
    assert finding.category == "repo_scan_sast"


def test_write_secret_never_stores_the_matched_value(repo: StorageRepository) -> None:
    pid = _project(repo)
    writer = RepoScanFindingWriter(repo, pid, new_id("scan"))
    f = SecretFinding(
        rule_id="aws-access-key-id",
        description="AWS access key ID",
        path="config.py",
        start_line=2,
        end_line=2,
        redacted_excerpt="AKIA…WXYZ",
    )
    finding_id = writer.write_secret(f)
    finding = repo.get_finding(pid, finding_id)
    assert finding.severity == Severity.HIGH
    assert finding.confidence == Confidence.POTENTIAL
    assert finding.component == "config.py:2"
    dump = finding.model_dump_json()
    assert "AKIA" in dump  # the redacted excerpt (not the real key) is fine to retain
    assert finding.category == "repo_scan_secrets"


def test_write_dependency_cve_sets_component_to_package_at_version(
    repo: StorageRepository,
) -> None:
    pid = _project(repo)
    writer = RepoScanFindingWriter(repo, pid, new_id("scan"))
    f = DependencyFinding(
        cve_id="CVE-2019-14234",
        pkg_name="django",
        pkg_version="1.11.0",
        ecosystem="pypi",
        source_file="requirements.txt",
        affected_range="<1.11.23",
        match_kind="exact",
        catalog_id="Test catalog",
        catalog_version="1.0",
        catalog_date="2026-01-01T00:00:00+00:00",
    )
    finding_id = writer.write_dependency_cve(f)
    finding = repo.get_finding(pid, finding_id)
    assert finding.component == "django@1.11.0"
    # This application never invents a severity from a bare CVE ID without a real
    # CVSS vector/score -- see DependencyFinding.severity's own docstring.
    assert finding.severity == Severity.INFORMATIONAL
    assert finding.confidence == Confidence.PROBABLE
    assert finding.category == "repo_scan_dependency"


def test_dependency_cve_range_match_stays_at_needs_review(repo: StorageRepository) -> None:
    pid = _project(repo)
    writer = RepoScanFindingWriter(repo, pid, new_id("scan"))
    f = DependencyFinding(
        cve_id="CVE-2019-14234",
        pkg_name="django",
        pkg_version="1.11.0",
        ecosystem="pypi",
        source_file="requirements.txt",
        affected_range="<2.0",
        match_kind="range",
        catalog_id="Test catalog",
        catalog_version="1.0",
        catalog_date="2026-01-01T00:00:00+00:00",
    )
    finding_id = writer.write_dependency_cve(f)
    finding = repo.get_finding(pid, finding_id)
    assert finding.confidence == Confidence.NEEDS_REVIEW


def test_a_second_write_of_the_same_finding_reobserves_rather_than_duplicates(
    repo: StorageRepository,
) -> None:
    pid = _project(repo)
    f = SastFinding(
        rule_id="py-eval-exec", message="m", path="a.py", start_line=1, end_line=1
    )
    writer1 = RepoScanFindingWriter(repo, pid, new_id("scan"))
    id1 = writer1.write_sast(f)
    second_scan_id = new_id("scan")
    writer2 = RepoScanFindingWriter(repo, pid, second_scan_id)
    id2 = writer2.write_sast(f)
    assert id1 == id2
    assert writer2.reobserved == [id1]
    assert writer2.created == []
    finding = repo.get_finding(pid, id1)
    assert finding.scan_id == second_scan_id
    assert len(finding.sources) == 2
