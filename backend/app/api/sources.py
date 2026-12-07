"""Uploaded source archives for CodeGuard: upload a ZIP, list, delete.

The archive is extracted as inert data (see `app.storage.source_upload` for every rule). It is
never executed or installed. A scan picks a recorded upload with the `upload_id` parameter.
"""

from __future__ import annotations

from fastapi import APIRouter, UploadFile

from app.api.deps import Repository
from app.core.errors import ValidationFailedError
from app.models.audit import AuditAction
from app.models.import_artifact import sanitize_display_filename
from app.models.source_upload import SourceUpload
from app.storage import source_upload as su
from app.storage.errors import InvalidRecordError, RecordTooLargeError

router = APIRouter(prefix="/api", tags=["codeguard"])


@router.post("/projects/{project_id}/sources", response_model=SourceUpload, status_code=201)
async def upload_source(project_id: str, repo: Repository, file: UploadFile) -> SourceUpload:
    repo.get_project(project_id)
    raw = await file.read(su.MAX_ARCHIVE_BYTES + 1)
    if len(raw) > su.MAX_ARCHIVE_BYTES:
        raise ValidationFailedError(
            f"Archive exceeds the {su.MAX_ARCHIVE_BYTES // (1024 * 1024)} MB limit"
        )
    name = sanitize_display_filename(file.filename or "source.zip")
    try:
        meta = repo.create_source_upload(project_id, raw, name)
    except (InvalidRecordError, RecordTooLargeError) as exc:
        repo.audit.record(
            AuditAction.SOURCE_UPLOADED,
            project_id=project_id,
            outcome="failure",
            metadata={"filename": name, "reason": str(exc)[:200]},
        )
        raise ValidationFailedError(str(exc)) from exc
    repo.audit.record(
        AuditAction.SOURCE_UPLOADED,
        project_id=project_id,
        target_ids=[meta.upload_id],
        metadata={
            "filename": name,
            "sha256": meta.sha256,
            "files": meta.file_count,
            "skipped": meta.skipped_count,
        },
    )
    return meta


@router.get("/projects/{project_id}/sources", response_model=list[SourceUpload])
def list_sources(project_id: str, repo: Repository) -> list[SourceUpload]:
    repo.get_project(project_id)
    return repo.list_source_uploads(project_id)


@router.delete("/projects/{project_id}/sources/{upload_id}", status_code=204)
def delete_source(project_id: str, upload_id: str, repo: Repository) -> None:
    repo.delete_source_upload(project_id, upload_id)
    repo.audit.record(
        AuditAction.SOURCE_DELETED, project_id=project_id, target_ids=[upload_id], metadata={}
    )
