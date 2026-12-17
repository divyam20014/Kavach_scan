"""Backend support for re-run, retest, scan-to-scan changes, report readiness and search."""

from __future__ import annotations

from datetime import timedelta

from fastapi.testclient import TestClient

from app.models.common import new_id, utc_now
from app.models.finding import FindingSource
from app.models.project import ScanPolicy
from app.models.scan import ScanJob, ScanModule, ScanState
from app.scanners.webapp.profile import build_profile, validate_parameters
from app.scanners.webapp.rules import RULES
from app.storage.repository import StorageRepository
from tests.conftest import make_finding
from tests.jobhelpers import attested_project


def _scan(
    repo: StorageRepository,
    pid: str,
    minutes_ago: int,
    *,
    targets: list[str] | None = None,
    parameters: dict[str, object] | None = None,
) -> ScanJob:
    at = utc_now() - timedelta(minutes=minutes_ago)
    return repo.create_scan(
        ScanJob(
            scan_id=new_id("scan"),
            project_id=pid,
            module=ScanModule.WEB_APP,
            state=ScanState.COMPLETED,
            targets=targets or ["https://app.example.com/"],
            parameters=parameters or {},
            created_at=at,
            updated_at=at,
        )
    )


def _seen(*scans: ScanJob) -> list[FindingSource]:
    return [FindingSource(tool="webscan", scan_id=s.scan_id) for s in scans]


def test_web_changes_compares_with_the_previous_scan_of_the_same_targets(
    client: TestClient, repo: StorageRepository
) -> None:
    pid = attested_project(repo).project_id
    _scan(repo, pid, 90)
    previous = _scan(repo, pid, 60)
    _scan(repo, pid, 30, targets=["https://other.example.com/"])
    _scan(repo, pid, 20, parameters={"only_rule": next(iter(RULES))})
    current = _scan(repo, pid, 10)
    for title, scans in [
        ("kept", (previous, current)),
        ("fresh", (current,)),
        ("gone", (previous,)),
    ]:
        repo.create_finding(make_finding(pid, title=title, scan_id=None, sources=_seen(*scans)))

    body = client.get(f"/api/projects/{pid}/scans/{current.scan_id}/web-changes").json()
    assert body["previous_scan_id"] == previous.scan_id
    assert [f["title"] for f in body["new"]] == ["fresh"]
    assert [f["title"] for f in body["still_open"]] == ["kept"]
    assert [f["title"] for f in body["not_seen"]] == ["gone"]


def test_web_changes_is_empty_for_a_first_scan(client: TestClient, repo: StorageRepository) -> None:
    pid = attested_project(repo).project_id
    first = _scan(repo, pid, 10)
    body = client.get(f"/api/projects/{pid}/scans/{first.scan_id}/web-changes").json()
    assert body["previous_scan_id"] is None
    assert body["new"] == body["still_open"] == body["not_seen"] == []


def test_only_rule_must_name_a_real_check() -> None:
    policy = ScanPolicy()
    rule = next(iter(RULES))
    assert validate_parameters({"only_rule": rule}, policy) == []
    assert build_profile({"only_rule": rule}, policy).only_rule == rule
    assert build_profile({}, policy).only_rule == ""
    assert validate_parameters({"only_rule": "NOT-A-RULE"}, policy) == [
        "only_rule 'NOT-A-RULE' is not a check of the web scanner"
    ]


def test_report_preview_lists_findings_without_evidence_or_remediation(
    client: TestClient, repo: StorageRepository
) -> None:
    pid = attested_project(repo).project_id
    bare = repo.create_finding(make_finding(pid, title="Bare", evidence_ids=[], remediation=""))
    repo.create_finding(make_finding(pid, title="Fixable", evidence_ids=[], remediation="Patch it"))
    body = client.post(f"/api/projects/{pid}/reports/preview", json={}).json()
    assert {g["title"] for g in body["missing_evidence"]} == {"Bare", "Fixable"}
    assert body["missing_remediation"] == [{"finding_id": bare.finding_id, "title": "Bare"}]


def test_findings_search_matches_rule_ids_and_cve_references(
    client: TestClient, repo: StorageRepository
) -> None:
    pid = attested_project(repo).project_id
    repo.create_finding(
        make_finding(
            pid,
            title="Outdated library",
            references=["https://nvd.nist.gov/vuln/detail/CVE-2026-12345"],
        )
    )
    repo.create_finding(make_finding(pid, title="Cookie flag", rule_id="WEB-COOKIE-TEST"))

    def titles(q: str) -> list[str]:
        page = client.get("/api/findings", params={"q": q}).json()
        return [i["finding"]["title"] for i in page["items"]]

    assert titles("cve-2026-12345") == ["Outdated library"]
    assert titles("web-cookie-test") == ["Cookie flag"]
