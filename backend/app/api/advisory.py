"""Advisory snapshot routes: import a signed snapshot archive, show its status, remove it.

The snapshot is a file the operator brings; nothing here contacts any service. Trusted
publisher keys live in `<data dir>/advisory/trusted_keys.txt`.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, UploadFile
from starlette.concurrency import run_in_threadpool

from app.advisory import store as store_module
from app.advisory.snapshot import SnapshotError
from app.advisory.store import AdvisoryStore, SnapshotStatus
from app.api.deps import Repository
from app.core.errors import ValidationFailedError
from app.models.audit import AuditAction
from app.models.common import StrictModel

router = APIRouter(prefix="/api", tags=["advisory"])


class AdvisorySnapshotStatus(StrictModel):
    installed: bool
    snapshot_version: str = ""
    built_at: str = ""
    key_id: str = ""
    counts: dict[str, int] = {}
    licenses: list[str] = []
    age_days: int | None = None
    stale: bool = False


def _response(s: SnapshotStatus) -> AdvisorySnapshotStatus:
    return AdvisorySnapshotStatus(
        installed=s.installed,
        snapshot_version=s.snapshot_version,
        built_at=s.built_at,
        key_id=s.key_id,
        counts=s.counts or {},
        licenses=list(s.licenses),
        age_days=s.age_days,
        stale=s.stale,
    )


@router.get("/advisory-snapshot", response_model=AdvisorySnapshotStatus)
def get_advisory_snapshot(repo: Repository) -> AdvisorySnapshotStatus:
    return _response(AdvisoryStore(repo.root).status())


@router.post("/advisory-snapshot/import", response_model=AdvisorySnapshotStatus, status_code=201)
async def import_advisory_snapshot(repo: Repository, file: UploadFile) -> AdvisorySnapshotStatus:
    store = AdvisoryStore(repo.root)
    folder = repo.root / "advisory"
    folder.mkdir(parents=True, exist_ok=True)
    upload = folder / f"upload-{uuid.uuid4().hex[:12]}.zip"
    try:
        size = 0
        with upload.open("wb") as out:
            while chunk := await file.read(1024 * 1024):
                size += len(chunk)
                if size > store_module.MAX_SNAPSHOT_BYTES:
                    raise ValidationFailedError(
                        f"snapshot size exceeds the {store_module.MAX_SNAPSHOT_BYTES} byte limit"
                    )
                out.write(chunk)
        try:
            status = await run_in_threadpool(store.install, upload, store.trusted_keys_path)
        except SnapshotError as exc:
            raise ValidationFailedError(str(exc)) from exc
    finally:
        upload.unlink(missing_ok=True)
    repo.audit.record(
        AuditAction.ADVISORY_SNAPSHOT_IMPORTED,
        metadata={
            "snapshot_version": status.snapshot_version,
            "key_id": status.key_id,
            "advisories": (status.counts or {}).get("advisories", 0),
        },
    )
    return _response(status)


@router.delete("/advisory-snapshot", status_code=204)
def remove_advisory_snapshot(repo: Repository) -> None:
    AdvisoryStore(repo.root).remove()
    repo.audit.record(AuditAction.ADVISORY_SNAPSHOT_REMOVED)
