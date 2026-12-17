"""Job routes (Phase 04): start/cancel/retry scans, job detail, events, console, kill switch.

Starting a job requires explicit confirmation, an active attested authorization, a valid
scope, in-scope targets, an available module and a free queue slot; otherwise nothing is
created. The job itself is executed by the filesystem-backed JobManager.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Query, Request, Response
from pydantic import Field, model_validator

from app.api.deps import Repository
from app.core.errors import ServiceUnavailableError
from app.core.redaction import redact, redact_text
from app.jobs.context import JobEvent
from app.jobs.manager import JobManager, ManagerStatus, ModuleAvailability, StartScanRequest
from app.jobs.states import is_terminal
from app.models.common import ShortText, StrictModel, utc_now
from app.models.scan import ScanJob
from app.storage.repository import KillSwitchState

router = APIRouter(prefix="/api", tags=["jobs"])


def get_manager(request: Request) -> JobManager:
    manager = getattr(request.app.state, "jobs", None)
    if manager is None:
        raise ServiceUnavailableError("The job manager is not running")
    return manager  # type: ignore[no-any-return]


class ScanDetail(StrictModel):
    scan: ScanJob
    active: bool
    terminal: bool
    elapsed_seconds: float | None


class EventPage(StrictModel):
    items: list[JobEvent]
    offset: int
    limit: int
    has_more: bool
    corrupt_lines: int


class ConsoleView(StrictModel):
    lines: list[str]


class KillSwitchRequest(StrictModel):
    engaged: bool
    # Optional when engaging: an emergency stop must not wait for typing.
    reason: ShortText = ""

    @model_validator(mode="after")
    def _release_needs_a_reason(self) -> KillSwitchRequest:
        if not self.engaged and len(self.reason.strip()) < 3:
            raise ValueError("Releasing the kill switch requires a reason of at least 3 characters")
        return self


class WebProfilePreview(StrictModel):
    profile: dict[str, Any]
    problems: list[str]
    parameters: dict[str, Any]


class RetryRequest(StrictModel):
    confirmed: bool
    idempotency_key: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._-]{8,64}$")


def _elapsed(scan: ScanJob, now: datetime) -> float | None:
    if scan.started_at is None:
        return None
    end = scan.finished_at or now
    return round((end - scan.started_at).total_seconds(), 1)


@router.get("/jobs/modules", response_model=list[ModuleAvailability])
def modules(request: Request) -> list[ModuleAvailability]:
    return get_manager(request).availability()


@router.get("/jobs/status", response_model=ManagerStatus)
def job_status(request: Request) -> ManagerStatus:
    return get_manager(request).status()


@router.get("/kill-switch", response_model=KillSwitchState)
def get_kill_switch(repo: Repository) -> KillSwitchState:
    return repo.get_kill_switch()


@router.put("/kill-switch", response_model=KillSwitchState)
def set_kill_switch(body: KillSwitchRequest, request: Request) -> Any:
    return get_manager(request).set_kill_switch(body.engaged, body.reason)


@router.post(
    "/projects/{project_id}/scans",
    response_model=ScanJob,
    status_code=202,
    responses={200: {"model": ScanJob, "description": "Existing job for this idempotency key"}},
)
def start_scan(
    project_id: str, body: StartScanRequest, request: Request, response: Response
) -> ScanJob:
    scan, created = get_manager(request).submit(project_id, body)
    if not created:
        response.status_code = 200
    return scan


@router.get("/projects/{project_id}/scans/{scan_id}", response_model=ScanDetail)
def scan_detail(project_id: str, scan_id: str, request: Request, repo: Repository) -> ScanDetail:
    scan = repo.get_scan(project_id, scan_id)
    manager = getattr(request.app.state, "jobs", None)
    active = manager is not None and scan_id in manager.status().active_jobs
    return ScanDetail(
        scan=scan,
        active=active,
        terminal=is_terminal(scan.state),
        elapsed_seconds=_elapsed(scan, utc_now()),
    )


@router.get("/projects/{project_id}/scans/{scan_id}/events", response_model=EventPage)
def scan_events(
    project_id: str,
    scan_id: str,
    repo: Repository,
    offset: Annotated[int, Query(ge=0, le=1_000_000)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> EventPage:
    repo.get_scan(project_id, scan_id)  # 404 / invalid id handling
    items, corrupt, more = repo.scan_events(project_id, scan_id).read_newest(
        offset=offset, limit=limit, parse=JobEvent.model_validate
    )
    # Defence in depth: writers redact already; re-redact on the way out too.
    safe = [
        e.model_copy(
            update={"message": redact_text(e.message, max_chars=2000), "data": redact(e.data)}
        )
        for e in items
    ]
    return EventPage(items=safe, offset=offset, limit=limit, has_more=more, corrupt_lines=corrupt)


@router.get("/projects/{project_id}/scans/{scan_id}/console", response_model=ConsoleView)
def scan_console(
    project_id: str,
    scan_id: str,
    repo: Repository,
    lines: Annotated[int, Query(ge=1, le=2000)] = 200,
) -> ConsoleView:
    repo.get_scan(project_id, scan_id)
    tail = repo.scan_console(project_id, scan_id).tail(lines)
    return ConsoleView(
        lines=[redact_text(line, max_chars=4000) for line in tail]
    )  # re-redacted on read


@router.post(
    "/projects/{project_id}/scans/{scan_id}/cancel", response_model=ScanJob, status_code=202
)
def cancel_scan(project_id: str, scan_id: str, request: Request) -> ScanJob:
    return get_manager(request).cancel(project_id, scan_id)


@router.post(
    "/projects/{project_id}/scans/{scan_id}/retry", response_model=ScanJob, status_code=202
)
def retry_scan(project_id: str, scan_id: str, body: RetryRequest, request: Request) -> ScanJob:
    if not body.confirmed:
        from app.core.errors import ValidationFailedError

        raise ValidationFailedError("Explicit confirmation is required to start a new job")
    return get_manager(request).retry(project_id, scan_id, idempotency_key=body.idempotency_key)


# ---------------------------------------------------------------------- web scanner (Phase 05)

RESULT_FILES = {
    "summary": "summary.json",
    "coverage": "coverage.json",
    "pages": "pages.json",
    "profile": "profile.json",
    "checklist": "checklist.json",
    # repo_scan (secrets / SAST / dependencies)
    "repo_scan_summary": "repo_scan_summary.json",
    # codeguard
    "codeguard_summary": "codeguard_summary.json",
    "codeguard_findings": "codeguard_findings.json",
    "codeguard_api_inventory": "codeguard_api_inventory.json",
    "codeguard_coverage": "codeguard_coverage.json",
    # repo_scan, generate_sbom: package inventory (name/version/ecosystem/declared license)
    "sbom": "sbom.json",
    # attack surface (Phase 06)
    "inventory": "inventory.json",
    "changes": "changes.json",
    "hosts": "hosts.json",
}
RESULT_MAX_BYTES = 16 * 1024 * 1024


@router.get("/projects/{project_id}/web-scan-profile", response_model=WebProfilePreview)
def web_scan_profile(
    project_id: str,
    repo: Repository,
    seed_paths: Annotated[str, Query(max_length=2000)] = "",
    max_pages: Annotated[int | None, Query(ge=1, le=100_000)] = None,
    max_depth: Annotated[int | None, Query(ge=0, le=100)] = None,
    respect_robots: bool = True,
    tls_verify: bool = True,
    check_cors: bool = True,
    run_tls_tool: bool = True,
    checklist: bool = False,
    checklist_write_methods: bool = False,
) -> WebProfilePreview:
    """Preview the web scan profile (checks, budgets, safe mode) for the start dialog."""
    from app.scanners.webapp.profile import build_profile, validate_parameters

    project = repo.get_project(project_id)
    params: dict[str, Any] = {
        "respect_robots": respect_robots,
        "tls_verify": tls_verify,
        "check_cors": check_cors,
        "run_tls_tool": run_tls_tool,
    }
    if checklist:
        params["checklist"] = True
    if checklist_write_methods:
        params["checklist_write_methods"] = True
    if seed_paths:
        params["seed_paths"] = seed_paths
    if max_pages is not None:
        params["max_pages"] = max_pages
    if max_depth is not None:
        params["max_depth"] = max_depth
    problems = validate_parameters(params, project.scan_policy)
    profile = build_profile(params if not problems else {}, project.scan_policy)
    return WebProfilePreview(
        profile=profile.model_dump(mode="json"),
        problems=problems,
        parameters=params,
    )


@router.get("/projects/{project_id}/scans/{scan_id}/checklist/export")
def export_checklist(
    project_id: str,
    scan_id: str,
    repo: Repository,
    format: Annotated[str, Query(pattern=r"^(html|csv)$")] = "html",  # noqa: A002
) -> Response:
    """The scan's security checklist as a printable sign-off sheet or a CSV."""
    import json

    from app.core.errors import NotFoundError
    from app.scanners.webapp.checklist.export import to_csv, to_html
    from app.storage.errors import RecordNotFoundError

    repo.get_scan(project_id, scan_id)
    try:
        raw = repo.read_scan_output(
            project_id, scan_id, "checklist.json", max_bytes=RESULT_MAX_BYTES
        )
        data = redact(json.loads(raw.decode("utf-8")), max_items=20_000)
    except (RecordNotFoundError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NotFoundError("This scan has no security checklist") from exc
    body, media = (to_csv(data), "text/csv") if format == "csv" else (to_html(data), "text/html")
    return Response(
        content=body,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="security-checklist.{format}"'},
    )


class ChangedFinding(StrictModel):
    finding_id: str
    title: str
    severity: str
    analyst_status: str


class WebScanChanges(StrictModel):
    previous_scan_id: str | None = None
    previous_at: str = ""
    new: list[ChangedFinding] = []
    still_open: list[ChangedFinding] = []
    not_seen: list[ChangedFinding] = []


@router.get("/projects/{project_id}/scans/{scan_id}/web-changes", response_model=WebScanChanges)
def web_scan_changes(project_id: str, scan_id: str, repo: Repository) -> WebScanChanges:
    """Findings of this web scan against the previous completed one of the same targets.

    "Not seen" is deliberately not called fixed: a page that was not crawled, or a check that
    could not run, also makes a finding disappear from a scan.
    """
    scan = repo.get_scan(project_id, scan_id)
    previous: ScanJob | None = None
    entries, _ = repo.summaries("scan", project_id)
    for other_id, entry in entries.items():
        if other_id == scan_id or str(entry.get("module")) != scan.module.value:
            continue
        if str(entry.get("state")) not in ("completed", "completed_with_warnings"):
            continue
        other = repo.get_scan(project_id, other_id)
        if other.parameters.get("only_rule") or sorted(other.targets) != sorted(scan.targets):
            continue
        if other.created_at >= scan.created_at:
            continue
        if previous is None or other.created_at > previous.created_at:
            previous = other
    if previous is None:
        return WebScanChanges()

    out = WebScanChanges(
        previous_scan_id=previous.scan_id, previous_at=previous.created_at.isoformat()
    )
    finding_entries, _ = repo.summaries("finding", project_id)
    for finding_id, entry in finding_entries.items():
        if entry.get("merged_into"):
            continue
        finding = repo.get_finding(project_id, finding_id)
        seen = {s.scan_id for s in finding.sources} | {finding.scan_id}
        now, before = scan_id in seen, previous.scan_id in seen
        if not (now or before):
            continue
        row = ChangedFinding(
            finding_id=finding_id,
            title=finding.title,
            severity=finding.severity.value,
            analyst_status=finding.analyst_status.value,
        )
        (out.still_open if now and before else out.new if now else out.not_seen).append(row)
    return out


@router.get("/projects/{project_id}/scans/{scan_id}/results/{kind}")
def scan_results(project_id: str, scan_id: str, kind: str, repo: Repository) -> Any:
    """Scanner outputs: summary/coverage/profile; web: pages; surface: inventory/changes/hosts."""
    import json

    from app.core.errors import NotFoundError

    name = RESULT_FILES.get(kind)
    if name is None:
        raise NotFoundError("Unknown result kind")
    repo.get_scan(project_id, scan_id)
    raw = repo.read_scan_output(project_id, scan_id, name, max_bytes=RESULT_MAX_BYTES)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NotFoundError("The result file is unreadable") from exc
    return redact(data, max_items=20_000)  # defence in depth: outputs are redacted at write
