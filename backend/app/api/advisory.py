"""Advisory snapshot routes: import a signed snapshot archive, show its status, remove it.

The snapshot is a file the operator brings; nothing here contacts any service. Trusted
publisher keys live in `<data dir>/advisory/trusted_keys.txt`.
"""

from __future__ import annotations

from fastapi import APIRouter, UploadFile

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
    try:
        status = await store.install_upload(file.read, store.trusted_keys_path)
    except SnapshotError as exc:
        raise ValidationFailedError(str(exc)) from exc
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
