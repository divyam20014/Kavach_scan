"""CodeGuard report API: preview and generate a per-scan report; downloads reuse the reports routes."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter
from pydantic import Field

from app.api.deps import Repository
from app.api.reports import ReportSummary, _summary
from app.core.errors import NotFoundError, ValidationFailedError
from app.models.audit import AuditAction
from app.models.common import AnalystStatus, StrictModel, new_id
from app.models.report import ReportFormat, ReportMetadata
from app.reports import codeguard_report as cgr
from app.storage.errors import RecordNotFoundError

router = APIRouter(prefix="/api", tags=["codeguard"])

CODEGUARD_FILE_NAMES: dict[ReportFormat, str] = {
    "html": "codeguard-report.html",
    "pdf": "codeguard-report.pdf",
    "json": "codeguard-report.json",
    "csv": "codeguard-report.csv",
}


class CodeGuardReportRequest(StrictModel):
    title: Annotated[str, Field(min_length=1, max_length=200)] = (
        "CodeGuard Source Code Security Report"
    )
    classification_label: Annotated[str, Field(min_length=1, max_length=100)] = "CONFIDENTIAL"
    min_severity: Literal["critical", "high", "medium", "low", "informational"] = "informational"
    statuses: list[AnalystStatus] | None = None
    include_code: bool = True
    group_repeated: bool = True
    formats: list[ReportFormat] = Field(
        default=["html", "pdf", "json", "csv"], min_length=1, max_length=4
    )

    def options(self) -> cgr.ReportOptions:
        return cgr.ReportOptions(
            title=self.title,
            classification_label=self.classification_label,
            min_severity=self.min_severity,
            statuses={s.value for s in self.statuses} if self.statuses else None,
            include_code=self.include_code,
            group_repeated=self.group_repeated,
        )


def _build(
    repo: Repository, project_id: str, scan_id: str, body: CodeGuardReportRequest
) -> cgr.CodeGuardReport:
    try:
        return cgr.build_report(repo, project_id, scan_id, body.options())
    except RecordNotFoundError as exc:
        raise NotFoundError("Scan not found in this project") from exc
    except cgr.ReportInputError as exc:
        raise ValidationFailedError(str(exc)) from exc


@router.post("/projects/{project_id}/scans/{scan_id}/codeguard/report/preview")
def preview_codeguard_report(
    project_id: str, scan_id: str, body: CodeGuardReportRequest, repo: Repository
) -> dict[str, Any]:
    """Read-only: what a generated report would contain, without writing anything."""
    rep = _build(repo, project_id, scan_id, body)
    return {
        "complete": rep.complete,
        "headline": cgr.headline(rep),
        "notes": rep.notes,
        "findings_in_scan": rep.summary.get("findings_total", 0),
        "findings_in_report": len(rep.findings),
        "excluded": rep.excluded,
        "by_severity": rep.counts["severity"],
        "by_status": rep.counts["status"],
        "endpoints": None if rep.endpoints is None else len(rep.endpoints),
    }


@router.post(
    "/projects/{project_id}/scans/{scan_id}/codeguard/report",
    response_model=ReportSummary,
    status_code=201,
)
def generate_codeguard_report(
    project_id: str, scan_id: str, body: CodeGuardReportRequest, repo: Repository
) -> ReportSummary:
    rep = _build(repo, project_id, scan_id, body)
    renderers = {
        "html": lambda: cgr.render_html(rep).encode("utf-8"),
        "pdf": lambda: cgr.render_pdf(rep),
        "json": lambda: cgr.to_json(rep),
        "csv": lambda: cgr.to_csv(rep),
    }
    rendered = {fmt: renderers[fmt]() for fmt in body.formats}
    report_id = new_id("report")
    metadata = ReportMetadata(
        report_id=report_id,
        project_id=project_id,
        title=body.title,
        classification_label=body.classification_label,
        formats=body.formats,
        finding_ids=[f.finding_id for f in rep.findings if f.finding_id],
        evidence_included=body.include_code,
        filters={
            "kind": "codeguard",
            "scan_id": scan_id,
            "min_severity": body.min_severity,
            "include_code": body.include_code,
            "statuses": sorted(s.value for s in body.statuses) if body.statuses else [],
            "complete": rep.complete,
        },
        generator_version=cgr.GENERATOR,
    )
    repo.save_report_metadata(metadata)
    file_sha = {
        fmt: repo.write_report_file(project_id, report_id, CODEGUARD_FILE_NAMES[fmt], data)
        for fmt, data in rendered.items()
    }
    created = repo.update_report_metadata(project_id, report_id, {"file_sha256": file_sha})
    repo.audit.record(
        AuditAction.REPORT_GENERATED,
        project_id=project_id,
        target_ids=[report_id],
        metadata={
            "kind": "codeguard",
            "scan_id": scan_id,
            "formats": body.formats,
            "finding_count": len(rep.findings),
            "complete": rep.complete,
        },
    )
    return _summary(created)


@router.get(
    "/projects/{project_id}/scans/{scan_id}/codeguard/reports", response_model=list[ReportSummary]
)
def list_codeguard_reports(project_id: str, scan_id: str, repo: Repository) -> list[ReportSummary]:
    page = repo.list_reports(project_id, offset=0, limit=200)
    return [
        _summary(m)
        for m in page.items
        if m.filters.get("kind") == "codeguard" and m.filters.get("scan_id") == scan_id
    ]
