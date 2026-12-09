"""Uploaded source trees in project backups (opt-in) and their safe restore."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile

import pytest

from app.backup.archive import export_archive, preview_archive, restore_archive
from app.core.errors import ValidationFailedError
from app.storage.errors import InvalidRecordError
from app.storage.repository import StorageRepository
from tests.surfacefixtures import surface_project


def _zip(files: dict[str, bytes | str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _project(repo: StorageRepository) -> str:
    return repo.create_project(surface_project([80], hosts=["x.test"])).project_id


def _members(archive: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(archive)) as zf:
        return {n: zf.read(n) for n in zf.namelist()}


def _repack(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _with_valid_checksums(members: dict[str, bytes]) -> bytes:
    manifest = json.loads(members["manifest.json"])
    manifest["checksums"] = {
        n: hashlib.sha256(d).hexdigest() for n, d in members.items() if n != "manifest.json"
    }
    members = {**members, "manifest.json": json.dumps(manifest).encode()}
    return _repack(members)


def _upload(repo: StorageRepository, pid: str) -> str:
    raw = _zip({"app.py": "print('hi')\n", "pkg/util.py": "x = 1\n", "README.md": "hello\n"})
    return repo.create_source_upload(pid, raw, "src.zip").upload_id


def test_sources_are_not_in_a_default_backup(repo: StorageRepository) -> None:
    pid = _project(repo)
    _upload(repo, pid)
    archive = export_archive(repo, pid)
    assert not [n for n in _members(archive) if n.startswith("sources/")]
    assert "sources" not in preview_archive(repo, archive).counts
    assert preview_archive(repo, archive).include_sources is False


def test_sources_round_trip_through_backup_and_restore(repo: StorageRepository) -> None:
    pid = _project(repo)
    uid = _upload(repo, pid)
    archive = export_archive(repo, pid, include_sources=True)
    preview = preview_archive(repo, archive)
    assert preview.include_sources is True
    assert preview.counts["sources"] == 1 and preview.checksum_mismatches == []

    result = restore_archive(repo, archive, confirmed=True, overwrite=True)
    assert result.counts["sources"] == 1
    meta = repo.get_source_upload(pid, uid)
    assert meta.file_count == 3
    tree = repo.source_upload_tree(pid, uid)
    assert (tree / "pkg" / "util.py").read_text() == "x = 1\n"


def test_archive_like_source_files_are_omitted_and_recorded(repo: StorageRepository) -> None:
    pid = _project(repo)
    raw = _zip({"app.py": "x = 1\n", "lib/dep.jar": _zip({"a.class": "x"})})
    uid = repo.create_source_upload(pid, raw, "src.zip").upload_id
    archive = export_archive(repo, pid, include_sources=True)
    assert not [n for n in _members(archive) if n.endswith("dep.jar")]
    assert "1 archive-like source file" in " ".join(preview_archive(repo, archive).warnings)

    restore_archive(repo, archive, confirmed=True, overwrite=True)
    meta = repo.get_source_upload(pid, uid)
    assert meta.file_count == 1
    assert any(s.path == "lib/dep.jar" and "not included" in s.reason for s in meta.skipped)


def test_restore_rejects_an_unlisted_source_file(repo: StorageRepository) -> None:
    pid = _project(repo)
    uid = _upload(repo, pid)
    members = _members(export_archive(repo, pid, include_sources=True))
    manifest = json.loads(members["manifest.json"])
    members[f"sources/{uid}/files/evil.py"] = b"import os\n"  # present, but never checksummed
    archive = _repack({**members, "manifest.json": json.dumps(manifest).encode()})
    with pytest.raises(ValidationFailedError, match="not listed in the manifest"):
        restore_archive(repo, archive, confirmed=True, overwrite=True)


@pytest.mark.parametrize(
    "bad",
    ["a/CON", "a/b.py ", "a/x|y.py", "a/../../escape.py"],
)
def test_restore_rejects_source_paths_an_upload_would_refuse(
    repo: StorageRepository, bad: str
) -> None:
    pid = _project(repo)
    uid = _upload(repo, pid)
    members = _members(export_archive(repo, pid, include_sources=True))
    members[f"sources/{uid}/files/{bad}"] = b"x = 1\n"
    archive = _with_valid_checksums(members)
    with pytest.raises(Exception, match="(?i)unsafe|cannot be restored|invalid"):
        restore_archive(repo, archive, confirmed=True, overwrite=True)


def test_restore_rejects_case_colliding_source_files(repo: StorageRepository) -> None:
    pid = _project(repo)
    uid = _upload(repo, pid)
    members = _members(export_archive(repo, pid, include_sources=True))
    members[f"sources/{uid}/files/APP.PY"] = b"x = 1\n"
    with pytest.raises(Exception, match="case-colliding"):
        restore_archive(repo, _with_valid_checksums(members), confirmed=True, overwrite=True)


def test_a_failed_source_restore_leaves_no_partial_tree(repo: StorageRepository) -> None:
    pid = _project(repo)
    uid = _upload(repo, pid)
    members = _members(export_archive(repo, pid, include_sources=True))
    members[f"sources/{uid}/files/APP.PY"] = b"x = 1\n"
    with pytest.raises(InvalidRecordError):
        restore_archive(repo, _with_valid_checksums(members), confirmed=True, overwrite=True)
    assert repo.list_source_uploads(pid) == []


def test_source_meta_for_another_project_is_rejected(repo: StorageRepository) -> None:
    pid = _project(repo)
    uid = _upload(repo, pid)
    members = _members(export_archive(repo, pid, include_sources=True))
    meta = json.loads(members[f"sources/{uid}/meta.json"])
    meta["project_id"] = "prj_" + "f" * 32
    members[f"sources/{uid}/meta.json"] = json.dumps(meta).encode()
    with pytest.raises(ValidationFailedError, match="project_id"):
        restore_archive(repo, _with_valid_checksums(members), confirmed=True, overwrite=True)


def test_oversized_sources_are_refused_not_truncated(
    repo: StorageRepository, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.backup import archive as mod

    pid = _project(repo)
    _upload(repo, pid)
    monkeypatch.setattr(mod._SourceBudget, "MAX_FILES", 2)
    with pytest.raises(ValidationFailedError, match="too large to include"):
        export_archive(repo, pid, include_sources=True)


def test_backup_endpoints_carry_sources_end_to_end(client, repo: StorageRepository) -> None:  # type: ignore[no-untyped-def]
    pid = _project(repo)
    uid = _upload(repo, pid)
    archive = client.get(f"/api/projects/{pid}/backup/export?include_sources=true").content
    assert any(n.startswith(f"sources/{uid}/files/") for n in _members(archive))
    preview = client.post("/api/backup/preview", files={"file": ("b.zip", archive)}).json()
    assert preview["include_sources"] is True and preview["counts"]["sources"] == 1
    restored = client.post(
        "/api/backup/restore?confirmed=true&overwrite=true", files={"file": ("b.zip", archive)}
    )
    assert restored.status_code == 200 and restored.json()["counts"]["sources"] == 1
    plain = client.get(f"/api/projects/{pid}/backup/export").content
    assert not [n for n in _members(plain) if n.startswith("sources/")]
