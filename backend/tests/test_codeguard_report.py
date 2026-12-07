"""Dedicated CodeGuard report: all formats, honesty about partial runs, triage, safety, isolation."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pypdf import PdfReader

from app.core.settings import RuntimeSettings
from app.models.common import AnalystStatus
from app.storage.repository import StorageRepository
from tests.test_codeguard_job import APP, AWS, make_project_for, run_job

ENGINES = ["injection", "api_security", "authentication", "secrets"]


@pytest.fixture
def scanned(repo: StorageRepository, settings: RuntimeSettings, tmp_path: Path) -> tuple[Any, Any]:
    (tmp_path / "app.py").write_text(APP, encoding="utf-8")
    (tmp_path / "conf.py").write_text(f'aws_access_key_id = "{AWS}"\n', encoding="utf-8")
    project = make_project_for(repo, tmp_path)
    scan = run_job(repo, settings, project, {"engines": ENGINES})
    assert scan.state.value in ("completed", "completed_with_warnings"), (
        scan.errors,
        scan.warnings,
    )
    return project, scan


def url(project: Any, scan: Any, tail: str = "") -> str:
    return f"/api/projects/{project.project_id}/scans/{scan.scan_id}/codeguard/report{tail}"


def overwrite(repo: StorageRepository, project: Any, scan: Any, name: str, data: bytes) -> None:
    repo.write_scan_output(project.project_id, scan.scan_id, name, data)


def read_json(repo: StorageRepository, project: Any, scan: Any, name: str) -> Any:
    return json.loads(repo.read_scan_output(project.project_id, scan.scan_id, name))


def generate(client: TestClient, project: Any, scan: Any, **body: Any) -> Any:
    return client.post(url(project, scan), json=body)


def download(client: TestClient, project: Any, report_id: str, fmt: str) -> Any:
    return client.get(f"/api/projects/{project.project_id}/reports/{report_id}/download/{fmt}")


def pdf_text(data: bytes) -> str:
    return "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(data)).pages)


# ------------------------------------------------------------------ generation and downloads


def test_generates_all_formats_and_downloads_match_stored_hashes(
    client: TestClient, repo: StorageRepository, scanned: Any
) -> None:
    project, scan = scanned
    r = generate(client, project, scan)
    assert r.status_code == 201, r.text
    body = r.json()
    assert (
        body["kind"] == "codeguard"
        and body["scan_id"] == scan.scan_id
        and set(body["formats"]) == {"html", "pdf", "json", "csv"}
    )
    assert body["finding_count"] >= 2
    meta = repo.get_report_metadata(project.project_id, body["report_id"])
    names = {
        "html": "codeguard-report.html",
        "pdf": "codeguard-report.pdf",
        "json": "codeguard-report.json",
        "csv": "codeguard-report.csv",
    }
    for fmt, fname in names.items():
        d = download(client, project, body["report_id"], fmt)
        assert d.status_code == 200 and fname in d.headers["content-disposition"]
        assert hashlib.sha256(d.content).hexdigest() == meta.file_sha256[fmt], (
            f"{fmt} differs from the stored hash"
        )
    assert download(client, project, body["report_id"], "pdf").content.startswith(b"%PDF")
    listed = client.get(
        f"/api/projects/{project.project_id}/scans/{scan.scan_id}/codeguard/reports"
    ).json()
    assert [x["report_id"] for x in listed] == [body["report_id"]]
    events = [
        e
        for e in repo.audit.list(project_id=project.project_id).items
        if e.action in ("report_generated", "report_downloaded")
    ]
    assert any(
        e.metadata.get("kind") == "codeguard" for e in events if e.action == "report_generated"
    )
    assert sum(1 for e in events if e.action == "report_downloaded") >= 4


def test_json_report_content_trace_triage_and_provenance(
    client: TestClient, repo: StorageRepository, scanned: Any
) -> None:
    project, scan = scanned
    rid = generate(client, project, scan, formats=["json"]).json()["report_id"]
    doc = json.loads(download(client, project, rid, "json").content)
    assert (
        doc["schema"] == "kavach-codeguard-report/1" and doc["completeness"]["status"] == "complete"
    )
    assert {e["name"] for e in doc["engines"]} == set(ENGINES)
    cmdi = next(f for f in doc["findings"] if f["rule_id"] == "CG-PY-CMDI")
    assert [t["kind"] for t in cmdi["trace"]][0] == "source" and cmdi["trace"][-1]["kind"] == "sink"
    assert cmdi["finding_id"] and cmdi["status"] == "new" and cmdi["confidence"] != "confirmed"
    sev = [f["severity"] for f in doc["findings"]]
    order = ["critical", "high", "medium", "low", "informational"]
    assert sev == sorted(sev, key=order.index), "findings are ordered by severity"
    assert doc["api_inventory"]["available"] and any(
        e["path"] == "/netcheck" for e in doc["api_inventory"]["endpoints"]
    )
    assert doc["coverage"]["languages"]["python"]["files"] == 2
    for name, digest in doc["input_sha256"].items():
        assert (
            hashlib.sha256(
                repo.read_scan_output(project.project_id, scan.scan_id, name)
            ).hexdigest()
            == digest
        )
    assert (
        doc["summary"]["findings_in_report"]
        == len(doc["findings"])
        == doc["summary"]["findings_in_scan"]
    )


def test_no_secret_value_in_any_format(client: TestClient, scanned: Any) -> None:
    project, scan = scanned
    rid = generate(client, project, scan).json()["report_id"]
    for fmt in ("html", "json", "csv"):
        assert AWS not in download(client, project, rid, fmt).text, fmt
    assert AWS not in pdf_text(download(client, project, rid, "pdf").content)
    assert "[REDACTED]" in download(client, project, rid, "json").text


def test_pdf_has_searchable_text_and_honest_summary(client: TestClient, scanned: Any) -> None:
    project, scan = scanned
    rid = generate(client, project, scan, formats=["pdf"]).json()["report_id"]
    text = pdf_text(download(client, project, rid, "pdf").content)
    assert (
        "CodeGuard Source Code Security Report" in text
        and "does not claim the repository is secure" in text
    )
    assert "CG-PY-CMDI" in text and "Executive summary" in text


# ------------------------------------------------------------------ honesty about the analysis


def test_partial_analysis_is_the_first_thing_the_report_says(
    client: TestClient, repo: StorageRepository, scanned: Any
) -> None:
    project, scan = scanned
    summary = read_json(repo, project, scan, "codeguard_summary.json")
    summary |= {"completeness": "partial", "failed_engines": ["secrets"]}
    summary["engines"] = [
        {**e, "status": "failed", "error": "engine did not complete"}
        if e["name"] == "secrets"
        else e
        for e in summary["engines"]
    ]
    overwrite(repo, project, scan, "codeguard_summary.json", json.dumps(summary).encode())
    preview = client.post(url(project, scan, "/preview"), json={}).json()
    assert preview["complete"] is False and "secrets" in preview["headline"]
    rid = generate(client, project, scan).json()["report_id"]
    html = download(client, project, rid, "html").text
    assert html.index("Partial analysis") < html.index("<h2>Findings</h2>")
    assert "banner partial" in html
    doc = json.loads(download(client, project, rid, "json").content)
    assert doc["completeness"]["status"] == "partial" and doc["completeness"]["failed_engines"] == [
        "secrets"
    ]
    assert "Partial analysis" in pdf_text(download(client, project, rid, "pdf").content)


def test_custom_rules_not_applied_is_stated(
    client: TestClient, repo: StorageRepository, scanned: Any
) -> None:
    project, scan = scanned
    summary = read_json(repo, project, scan, "codeguard_summary.json")
    summary |= {
        "custom_rules_error": "custom rules could not be loaded and were NOT applied: x",
        "completeness": "partial",
    }
    overwrite(repo, project, scan, "codeguard_summary.json", json.dumps(summary).encode())
    assert "NOT applied" in client.post(url(project, scan, "/preview"), json={}).json()["headline"]


def test_missing_optional_outputs_are_unavailable_not_empty(
    client: TestClient, repo: StorageRepository, scanned: Any
) -> None:
    project, scan = scanned
    overwrite(repo, project, scan, "codeguard_api_inventory.json", b"{broken")
    overwrite(repo, project, scan, "codeguard_coverage.json", b"[]")
    rid = generate(client, project, scan).json()["report_id"]
    html = download(client, project, rid, "html").text
    assert (
        "API inventory output is missing or unreadable" in html
        and "<h2>API inventory</h2>" not in html
    )
    doc = json.loads(download(client, project, rid, "json").content)
    assert (
        doc["api_inventory"]["available"] is False
        and doc["coverage"] is None
        and len(doc["completeness"]["report_notes"]) == 2
    )
    assert client.post(url(project, scan, "/preview"), json={}).json()["complete"] is False


# ------------------------------------------------------------------ triage, filters, options


def test_false_positives_are_excluded_by_default_and_counted(
    client: TestClient, repo: StorageRepository, scanned: Any
) -> None:
    project, scan = scanned
    f = next(
        x
        for x in repo.list_findings(project.project_id, limit=100).items
        if x.rule_id == "CG-PY-CMDI"
    )
    repo.update_finding(
        project.project_id,
        f.finding_id,
        lambda cur: cur.model_copy(update={"analyst_status": AnalystStatus.FALSE_POSITIVE}),
    )
    default = client.post(url(project, scan, "/preview"), json={}).json()
    assert default["excluded"]["false_positive_or_status"] == 1
    assert default["findings_in_report"] == default["findings_in_scan"] - 1
    everything = client.post(
        url(project, scan, "/preview"), json={"statuses": [s.value for s in AnalystStatus]}
    ).json()
    assert (
        everything["findings_in_report"] == everything["findings_in_scan"]
        and everything["by_status"]["false_positive"] == 1
    )
    rid = generate(client, project, scan, formats=["json"]).json()["report_id"]
    doc = json.loads(download(client, project, rid, "json").content)
    assert (
        all(x["rule_id"] != "CG-PY-CMDI" for x in doc["findings"])
        and doc["summary"]["excluded"]["false_positive_or_status"] == 1
    )


def test_severity_threshold_and_include_code_option(client: TestClient, scanned: Any) -> None:
    project, scan = scanned
    full = client.post(url(project, scan, "/preview"), json={}).json()
    high = client.post(url(project, scan, "/preview"), json={"min_severity": "critical"}).json()
    assert (
        high["findings_in_report"] < full["findings_in_report"]
        and high["excluded"]["below_severity"] > 0
    )
    rid = generate(client, project, scan, formats=["json", "html"], include_code=False).json()[
        "report_id"
    ]
    doc = json.loads(download(client, project, rid, "json").content)
    assert all("code" not in f and "secure_example" not in f for f in doc["findings"])
    assert all(t["code"] == "" for f in doc["findings"] for t in f["trace"])
    assert "Flagged line" not in download(client, project, rid, "html").text


# ------------------------------------------------------------------ output safety


def test_html_escapes_and_csv_neutralises_hostile_text(
    client: TestClient, repo: StorageRepository, scanned: Any
) -> None:
    project, scan = scanned
    doc = read_json(repo, project, scan, "codeguard_findings.json")
    doc["findings"][0] |= {
        "title": "<script>alert(1)</script>",
        "path": '=HYPERLINK("http://x")',
        "message": "<img src=x onerror=alert(1)>",
    }
    overwrite(repo, project, scan, "codeguard_findings.json", json.dumps(doc).encode())
    rid = generate(client, project, scan, formats=["html", "csv", "pdf"]).json()["report_id"]
    html = download(client, project, rid, "html").text
    assert (
        "<script>alert(1)</script>" not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    )
    assert "<img src=x" not in html
    rows = download(client, project, rid, "csv").text.splitlines()
    assert any(r.split(",")[6].startswith("'=") for r in rows[1:]) or any(
        "'=HYPERLINK" in r for r in rows
    )
    assert not any(line.startswith("=") for r in rows for line in r.split(","))
    assert download(client, project, rid, "pdf").content.startswith(b"%PDF")


def test_secret_like_text_in_findings_is_redacted_a_second_time(
    client: TestClient, repo: StorageRepository, scanned: Any
) -> None:
    project, scan = scanned
    doc = read_json(repo, project, scan, "codeguard_findings.json")
    doc["findings"][0]["message"] = f"leaked key {AWS} in text"
    overwrite(repo, project, scan, "codeguard_findings.json", json.dumps(doc).encode())
    rid = generate(client, project, scan, formats=["json", "html"]).json()["report_id"]
    assert (
        AWS not in download(client, project, rid, "json").text
        and AWS not in download(client, project, rid, "html").text
    )


# ------------------------------------------------------------------ errors and isolation


def test_errors_and_project_isolation(
    client: TestClient,
    repo: StorageRepository,
    settings: RuntimeSettings,
    scanned: Any,
    tmp_path: Path,
) -> None:
    project, scan = scanned
    assert client.post(url(project, scan), json={"formats": []}).status_code == 422
    assert client.post(url(project, scan), json={"min_severity": "nope"}).status_code == 422
    assert client.post(url(project, scan), json={"unknown": 1}).status_code == 422
    missing = type("S", (), {"scan_id": "scn_" + "0" * 32})()
    assert client.post(url(project, missing, "/preview"), json={}).status_code == 404
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    (other_dir / "x.py").write_text("x = 1\n", encoding="utf-8")
    other = make_project_for(repo, other_dir)
    assert client.post(url(other, scan, "/preview"), json={}).status_code == 404, (
        "a scan id from another project must not resolve"
    )
    assert (
        client.get(
            f"/api/projects/{other.project_id}/scans/{scan.scan_id}/codeguard/reports"
        ).json()
        == []
    )
    overwrite(repo, project, scan, "codeguard_findings.json", b"{not json")
    assert client.post(url(project, scan, "/preview"), json={}).status_code == 422


def test_report_for_a_non_codeguard_scan_is_refused(
    client: TestClient, repo: StorageRepository, scanned: Any
) -> None:
    from app.models.common import new_id
    from app.models.scan import ScanJob

    project, _ = scanned
    web = repo.create_scan(
        ScanJob(
            scan_id=new_id("scan"), project_id=project.project_id, module="web_app", state="failed"
        )
    )
    resp = client.post(url(project, web, "/preview"), json={})
    assert resp.status_code == 422 and "not a CodeGuard scan" in resp.text
