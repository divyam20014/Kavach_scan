"""Metadata for an uploaded source archive that CodeGuard can scan (no secrets, no file bodies)."""

from __future__ import annotations

from typing import Annotated

from pydantic import Field

from app.models.common import StrictModel, UtcDatetime, utc_now

MAX_SKIPPED_RECORDED = 50


class SkippedEntry(StrictModel):
    path: Annotated[str, Field(max_length=300)]
    reason: Annotated[str, Field(max_length=200)]


class SourceUpload(StrictModel):
    upload_id: str
    project_id: str
    filename: Annotated[str, Field(max_length=200)]
    sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    size_bytes: int = Field(ge=0)
    file_count: int = Field(ge=0)
    extracted_bytes: int = Field(ge=0)
    # Entries that were not extracted (too large, path too long for this OS, ...). The total
    # is exact; only the first MAX_SKIPPED_RECORDED are listed.
    skipped_count: int = Field(default=0, ge=0)
    skipped: list[SkippedEntry] = Field(default_factory=list, max_length=MAX_SKIPPED_RECORDED)
    created_at: UtcDatetime = Field(default_factory=utc_now)
