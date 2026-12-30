"""The offline snapshot builder."""

from __future__ import annotations

import base64
import shutil
import socket
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import advisory_build  # noqa: E402

from app.advisory.signing import generate_keypair, key_id, verify_snapshot  # noqa: E402
from app.advisory.snapshot import SnapshotReader  # noqa: E402

FIX = Path(__file__).parent / "advisory_fixtures"
DUMP = FIX / "osv_dump"


def _keys(tmp_path: Path) -> tuple[Path, bytes]:
    private, public = generate_keypair()
    key_file = tmp_path / "release.private"
    key_file.write_text(base64.b64encode(private).decode("ascii"), encoding="ascii")
    return key_file, public


def _build(
    tmp_path: Path, *extra: str, dump: Path = DUMP, out: str = "snap"
) -> tuple[int, Path, bytes]:
    key_file, public = _keys(tmp_path)
    code = advisory_build.main(
        [
            "--osv",
            str(dump),
            "--out",
            str(tmp_path / out),
            "--version",
            "2026.12.30",
            "--built-at",
            "2026-12-30T00:00:00Z",
            "--key",
            str(key_file),
            "--license",
            "CC-BY-4.0",
            *extra,
        ]
    )
    return code, tmp_path / out, public


def test_builder_end_to_end(tmp_path: Path) -> None:
    code, snap, public = _build(
        tmp_path, "--epss", str(FIX / "epss.csv"), "--kev", str(FIX / "kev.json")
    )
    assert code == 0
    assert verify_snapshot(snap, {key_id(public): public}) == key_id(public)
    reader = SnapshotReader(snap)
    reader.verify_all()
    django = reader.lookup("PyPI", "django")[0]
    assert (django.epss, django.kev) == (0.42, False)
    flask = reader.lookup("PyPI", "Flask")[0]
    assert flask.kev is True and flask.epss == 0.01
    assert reader.manifest.meta.snapshot_version == "2026.12.30"
    assert reader.manifest.meta.licenses == ("CC-BY-4.0",)
    assert reader.manifest.counts["advisories"] == 3
    assert django.license == "CC-BY-4.0" and django.source == "osv"


def test_builder_reads_zip_and_directory_equally(tmp_path: Path) -> None:
    archive = tmp_path / "all.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        for f in DUMP.rglob("*.json"):
            zf.write(f, f.relative_to(DUMP).as_posix())
    _code1, from_dir, _ = _build(tmp_path, out="from_dir")
    _code2, from_zip, _ = _build(tmp_path, dump=archive, out="from_zip")
    assert (from_dir / "manifest.json").read_bytes() == (from_zip / "manifest.json").read_bytes()


def test_builder_counts_skipped_files_and_continues(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    dump = tmp_path / "dump"
    shutil.copytree(DUMP, dump)
    (dump / "PyPI" / "broken.json").write_text("{ not json", encoding="utf-8")
    (dump / "PyPI" / "git-only.json").write_text(
        (FIX / "osv_git_only.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    code, snap, _ = _build(tmp_path, dump=dump)
    assert code == 0
    out = capsys.readouterr().out
    assert "1 unreadable" in out and "1 without usable ranges" in out
    assert SnapshotReader(snap).manifest.counts["advisories"] == 3


def test_builder_is_reproducible(tmp_path: Path) -> None:
    key_file, _public = _keys(tmp_path)
    args = [
        "--osv",
        str(DUMP),
        "--version",
        "v1",
        "--built-at",
        "2026-12-30T00:00:00Z",
        "--key",
        str(key_file),
    ]
    assert advisory_build.main([*args, "--out", str(tmp_path / "a")]) == 0
    assert advisory_build.main([*args, "--out", str(tmp_path / "b")]) == 0
    for f in sorted((tmp_path / "a").rglob("*")):
        if f.is_file():
            assert (
                f.read_bytes() == (tmp_path / "b" / f.relative_to(tmp_path / "a")).read_bytes()
            ), f


def test_builder_makes_no_network_calls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(self, *a, **kw):  # type: ignore[no-untyped-def]
        raise AssertionError("the builder tried to open a network connection")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    code, _snap, _ = _build(tmp_path)
    assert code == 0


def test_builder_refuses_to_write_into_a_non_empty_directory(tmp_path: Path) -> None:
    out = tmp_path / "snap"
    out.mkdir()
    (out / "precious.txt").write_text("keep me", encoding="utf-8")
    code, _snap, _ = _build(tmp_path)
    assert code == 2
    assert (out / "precious.txt").read_text(encoding="utf-8") == "keep me"


def test_builder_with_nothing_to_read_is_a_usage_error(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    code, snap, _ = _build(tmp_path, dump=empty)
    assert code == 2 and not (snap / "manifest.json").exists()


def test_builder_rejects_unknown_input_kind(tmp_path: Path) -> None:
    junk = tmp_path / "dump.txt"
    junk.write_text("x", encoding="utf-8")
    code, _snap, _ = _build(tmp_path, dump=junk)
    assert code == 2


def test_builder_skips_oversized_zip_members(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = tmp_path / "all.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        for f in DUMP.rglob("*.json"):
            zf.write(f, f.relative_to(DUMP).as_posix())
    monkeypatch.setattr(advisory_build, "MAX_MEMBER_BYTES", 200)
    code, snap, _ = _build(tmp_path, dump=archive)
    assert code in (0, 2)
    if code == 0:
        assert SnapshotReader(snap).manifest.counts["advisories"] < 3


def test_keygen_writes_a_usable_pair(tmp_path: Path) -> None:
    assert advisory_build.main(["keygen", "--out", str(tmp_path / "release")]) == 0
    private = base64.b64decode((tmp_path / "release.private").read_text(encoding="ascii"))
    public = base64.b64decode((tmp_path / "release.public").read_text(encoding="ascii"))
    assert len(private) == 32 and len(public) == 32
    key_file = tmp_path / "release.private"
    code = advisory_build.main(
        ["--osv", str(DUMP), "--out", str(tmp_path / "s"), "--version", "v", "--key", str(key_file)]
    )
    assert code == 0
    assert verify_snapshot(tmp_path / "s", {key_id(public): public})


def test_keygen_refuses_to_overwrite(tmp_path: Path) -> None:
    (tmp_path / "release.private").write_text("existing", encoding="utf-8")
    assert advisory_build.main(["keygen", "--out", str(tmp_path / "release")]) == 2
    assert (tmp_path / "release.private").read_text(encoding="utf-8") == "existing"
