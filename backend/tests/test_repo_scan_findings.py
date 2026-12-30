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


def _snapshot_finding(**over):  # type: ignore[no-untyped-def]
    base = dict(
        cve_id="CVE-2023-1", pkg_name="django", pkg_version="3.2.10", ecosystem="pypi",
        source_file="requirements.txt", affected_range="fixed in 3.2.20", match_kind="exact",
        catalog_id="advisory-snapshot", catalog_version="2026.12.30",
        catalog_date="2026-12-30T00:00:00Z", advisory_id="GHSA-1", aliases=("CVE-2023-1",),
        fixed_versions=("3.2.20",), severity_label="high",
        cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", cwe_ids=("CWE-20", "CWE-bad"),
        epss=0.42, kev=True, summary="Bad input handling", from_snapshot=True,
    )
    base.update(over)
    return DependencyFinding(**base)


def test_snapshot_finding_is_written_with_severity_fix_kev_and_cwe(
    repo: StorageRepository,
) -> None:
    pid = _project(repo)
    writer = RepoScanFindingWriter(repo, pid, new_id("scan"))
    finding = repo.get_finding(pid, writer.write_dependency_cve(_snapshot_finding()))
    assert finding.severity == Severity.HIGH and finding.confidence == Confidence.PROBABLE
    assert finding.rule_id == "CVE-2023-1" and finding.component == "django@3.2.10"
    assert "3.2.20" in finding.summary and "Known exploited" in finding.summary
    assert "42" in finding.summary  # EPSS as a percentage
    assert finding.cwe_ids == [20]  # the raw id is kept even without a curated title
    assert "https://github.com/advisories/GHSA-1" in finding.references
    assert "https://nvd.nist.gov/vuln/detail/CVE-2023-1" in finding.references


def test_snapshot_finding_without_a_fix_says_so(repo: StorageRepository) -> None:
    pid = _project(repo)
    writer = RepoScanFindingWriter(repo, pid, new_id("scan"))
    f = _snapshot_finding(fixed_versions=(), kev=False, epss=None, affected_range="no fix")
    finding = repo.get_finding(pid, writer.write_dependency_cve(f))
    assert "no fixed version" in finding.summary and "Known exploited" not in finding.summary


def test_snapshot_findings_for_two_advisories_do_not_collide(repo: StorageRepository) -> None:
    pid = _project(repo)
    writer = RepoScanFindingWriter(repo, pid, new_id("scan"))
    a = writer.write_dependency_cve(_snapshot_finding())
    b = writer.write_dependency_cve(_snapshot_finding(advisory_id="GHSA-2"))
    assert a != b
