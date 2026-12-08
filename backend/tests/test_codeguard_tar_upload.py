"""Tar-family source uploads: the same safety rules as ZIP, applied to tar, tar.gz, tar.bz2 and tar.xz."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import tarfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.storage import source_upload as su
from app.storage.repository import StorageRepository
from tests.test_codeguard_ingestion import APP, make_zip
from tests.test_codeguard_job import make_project_for

PROJECT_URL = "/api/projects"


def make_tar(
    entries: dict[str, bytes | str],
    *,
    kinds: dict[str, bytes] | None = None,
    link_targets: dict[str, str] | None = None,
) -> bytes:
    """A plain tar. `kinds` maps a name to a tarfile type byte (symlink, device, ...)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name, data in entries.items():
            body = data.encode() if isinstance(data, str) else data
            info = tarfile.TarInfo(name)
            kind = (kinds or {}).get(name)
            if kind is not None:
                info.type = kind
                info.linkname = (link_targets or {}).get(name, "target")
                tf.addfile(info)
                continue
            info.size = len(body)
            tf.addfile(info, io.BytesIO(body))
    return buf.getvalue()


def extract(tmp_path: Path, raw: bytes) -> tuple[su.ExtractResult, Path]:
    dest = tmp_path / "out"
    dest.mkdir(exist_ok=True)
    return su.extract_source_archive(raw, dest), dest


COMPRESSORS = {
    "tar": lambda b: b,
    "tar.gz": gzip.compress,
    "tar.bz2": bz2.compress,
    "tar.xz": lzma.compress,
}


@pytest.mark.parametrize("fmt", sorted(COMPRESSORS))
def test_each_tar_format_extracts_and_strips_the_wrapper_directory(tmp_path: Path, fmt: str) -> None:
    raw = COMPRESSORS[fmt](make_tar({"proj-main/app.py": "x = 1\n", "proj-main/lib/util.py": "y = 2\n"}))
    result, dest = extract(tmp_path, raw)
    assert result.file_count == 2 and result.skipped_total == 0
    assert (dest / "app.py").read_text() == "x = 1\n"
    assert (dest / "lib" / "util.py").read_text() == "y = 2\n"
    assert not (dest / "proj-main").exists()


def test_a_wrapper_directory_with_the_same_name_as_a_child_unwraps_correctly(tmp_path: Path) -> None:
    result, dest = extract(tmp_path, make_tar({"a/a/x.py": "1", "a/b.py": "2"}))
    assert (dest / "a" / "x.py").read_text() == "1" and (dest / "b.py").read_text() == "2"
    assert result.file_count == 2


def test_multiple_top_level_entries_are_kept_as_they_are(tmp_path: Path) -> None:
    _, dest = extract(tmp_path, make_tar({"a.py": "1", "src/b.py": "2"}))
    assert (dest / "a.py").exists() and (dest / "src" / "b.py").exists()


@pytest.mark.parametrize("name", ["../evil.py", "a/../../evil.py", "/etc/passwd", "C:/x.py", "a/./b.py"])
def test_traversal_and_absolute_paths_reject_the_whole_tar(tmp_path: Path, name: str) -> None:
    with pytest.raises(su.SourceArchiveError):
        extract(tmp_path, gzip.compress(make_tar({"ok.py": "x", name: "boom"})))
    assert not (tmp_path / "evil.py").exists()


@pytest.mark.parametrize(
    "kind", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.FIFOTYPE]
)
def test_links_and_special_files_reject_the_whole_tar(tmp_path: Path, kind: bytes) -> None:
    raw = make_tar({"ok.py": "x", "bad": ""}, kinds={"bad": kind}, link_targets={"bad": "/etc/passwd"})
    with pytest.raises(su.SourceArchiveError, match="regular files"):
        extract(tmp_path, raw)


def test_case_colliding_entries_reject_the_tar(tmp_path: Path) -> None:
    with pytest.raises(su.SourceArchiveError, match="case-colliding"):
        extract(tmp_path, make_tar({"App.py": "a", "app.py": "b"}))


def test_oversized_and_unsupported_names_are_skipped_and_recorded(tmp_path: Path) -> None:
    raw = make_tar({"ok.py": "x = 1\n", "big.bin": b"0" * (su.MAX_FILE_BYTES + 1), "a|b.py": "x"})
    result, dest = extract(tmp_path, raw)
    assert result.file_count == 1 and result.skipped_total == 2
    assert {r for _, r in result.skipped} >= {"name cannot be created on this operating system"}
    assert not (dest / "big.bin").exists()


def test_a_decompression_bomb_is_rejected_by_actual_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(su, "MAX_EXTRACTED_BYTES", 50_000)
    monkeypatch.setattr(su, "MAX_FILE_BYTES", 10_000)
    raw = gzip.compress(make_tar({f"f{i}.txt": b"0" * 9_000 for i in range(10)}))
    assert len(raw) < 5_000  # tiny on the wire, large once decompressed
    with pytest.raises(su.SourceArchiveError, match="expands beyond"):
        extract(tmp_path, raw)


def test_skipped_oversized_members_still_count_toward_the_expansion_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(su, "MAX_EXTRACTED_BYTES", 50_000)
    monkeypatch.setattr(su, "MAX_FILE_BYTES", 1_000)
    raw = gzip.compress(make_tar({f"big{i}.bin": b"0" * 20_000 for i in range(10)} | {"a.py": "x"}))
    with pytest.raises(su.SourceArchiveError, match="expands beyond"):
        extract(tmp_path, raw)


def test_entry_count_limit_applies(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(su, "MAX_ENTRIES", 3)
    with pytest.raises(su.SourceArchiveError, match="more than 3 entries"):
        extract(tmp_path, make_tar({f"f{i}.py": "x" for i in range(4)}))


def test_truncated_and_corrupt_compressed_tars_are_rejected_cleanly(tmp_path: Path) -> None:
    good = gzip.compress(make_tar({"a.py": "x" * 5000}))
    for raw in (good[: len(good) // 2], good[:10] + b"\x00" * 30 + good[40:]):
        with pytest.raises(su.SourceArchiveError):
            extract(tmp_path, raw)
    with pytest.raises(su.SourceArchiveError, match="no extractable files"):
        extract(tmp_path, gzip.compress(make_tar({})))


def test_unknown_bytes_are_not_an_archive(tmp_path: Path) -> None:
    with pytest.raises(su.SourceArchiveError, match="not a ZIP or tar"):
        extract(tmp_path, b"hello world, definitely not an archive" * 20)


# ------------------------------------------------------------------ through the API


def test_a_tar_gz_uploads_lists_and_extracts_like_a_zip(
    client: TestClient, repo: StorageRepository, tmp_path: Path
) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    project = make_project_for(repo, empty)
    raw = gzip.compress(make_tar({"repo/app.py": APP, "repo/README.md": "# hi\n"}))
    r = client.post(
        f"{PROJECT_URL}/{project.project_id}/sources",
        files={"file": ("repo.tar.gz", raw, "application/gzip")},
    )
    assert r.status_code == 201, r.text
    meta = r.json()
    assert meta["filename"] == "repo.tar.gz" and meta["file_count"] == 2
    assert meta["skipped_count"] == 0
    tree = repo.source_upload_tree(project.project_id, meta["upload_id"])
    assert (tree / "app.py").is_file()
    listed = client.get(f"{PROJECT_URL}/{project.project_id}/sources").json()
    assert [u["upload_id"] for u in listed] == [meta["upload_id"]]


def test_zip_uploads_still_work(tmp_path: Path) -> None:
    result, dest = extract(tmp_path, make_zip({"a.py": "x = 1\n"}))
    assert result.file_count == 1 and (dest / "a.py").exists()
