"""Regressions found by the whole-branch review of the advisory snapshot (Phase 1)."""

from __future__ import annotations

import base64
import dataclasses
import sys
import threading
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.advisory.model import AffectedRange, Event
from app.advisory.osv import AdvisoryParseError, parse_osv
from app.advisory.signing import generate_keypair, load_trusted_keys
from app.advisory.snapshot import SnapshotError
from app.advisory.store import AdvisoryStore
from app.advisory.versions import VersionError, compare, is_affected
from app.storage.repository import StorageRepository
from tests.advisory_helpers import advisory, make_snapshot, pkg, trust, zip_dir

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import advisory_build  # noqa: E402


def _installed(tmp_path: Path, advisories=None, **kw) -> tuple[AdvisoryStore, Path, bytes]:  # type: ignore[no-untyped-def]
    snap, public = make_snapshot(
        tmp_path / "snap", advisories or [advisory("GHSA-1", pkg("PyPI", "django"))], **kw
    )
    archive = zip_dir(snap, tmp_path / "snap.zip")
    keys = trust(tmp_path / "data" / "advisory" / "trusted_keys.txt", public)
    return AdvisoryStore(tmp_path / "data"), archive, keys  # type: ignore[return-value]


def _r(*events: tuple[str, str]) -> AffectedRange:
    return AffectedRange("ECOSYSTEM", tuple(Event(k, v) for k, v in events))  # type: ignore[arg-type]


# C1 -------------------------------------------------------------------------------------------
@pytest.mark.parametrize("ch", ["\u2028", "\u2029", "\x85", "\x0b", "\x1c"])
def test_unicode_line_separators_in_an_advisory_do_not_break_the_shard(
    tmp_path: Path, ch: str
) -> None:
    adv = dataclasses.replace(advisory("GHSA-1", pkg("PyPI", "django")), summary=f"a{ch}b")
    store, archive, keys = _installed(tmp_path, [adv])
    store.install(archive, keys)
    found = store.lookup("PyPI", "django", "3.2.10")
    assert found and found[0].summary == f"a{ch}b"


# C2 -------------------------------------------------------------------------------------------
def test_packagist_is_not_compared_as_semver() -> None:
    with pytest.raises(VersionError):
        compare("Packagist", "2.4.6", "2.4.6-p3")
    assert (
        is_affected("Packagist", "2.4.6", [_r(("introduced", "0"), ("fixed", "2.4.6-p3"))]) is None
    )


# I1 -------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "events",
    [
        (("introduced", "0"), ("fixed", "2.0.0"), ("introduced", "2.0.0"), ("fixed", "3.0.0")),
        (
            ("introduced", "0"),
            ("last_affected", "2.0.0"),
            ("introduced", "2.0.0"),
            ("fixed", "3.0.0"),
        ),
        (("introduced", "0"), ("fixed", "2.0"), ("introduced", "2.0.0"), ("fixed", "3.0.0")),
    ],
)
def test_contiguous_intervals_in_one_range_stay_affected(
    events: tuple[tuple[str, str], ...],
) -> None:
    assert is_affected("npm", "2.5.0", [_r(*events)]) is True


# I2 -------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "bad", ["${spring.version}", "[1.0,2.0)", "LATEST", "garbage !!", "1.0 2.0"]
)
def test_maven_rejects_placeholders_ranges_and_keywords(bad: str) -> None:
    assert is_affected("Maven", bad, [_r(("introduced", "0"), ("fixed", "5.3"))]) is None


@pytest.mark.parametrize("ok", ["1.0", "r09", "2.0.0-SNAPSHOT", "1.0.0.Final", "5.3.1+build.2"])
def test_maven_still_accepts_real_versions(ok: str) -> None:
    assert is_affected("Maven", ok, [_r(("introduced", "0"), ("fixed", "99"))]) is True


# I3 -------------------------------------------------------------------------------------------
def test_built_at_without_a_timezone_installs_and_reports_status(tmp_path: Path) -> None:
    snap, public = make_snapshot(tmp_path / "snap", [advisory("GHSA-1", pkg("PyPI", "django"))])
    import json

    doc = json.loads((snap / "manifest.json").read_text(encoding="utf-8"))
    doc["meta"]["built_at"] = "2026-12-30"
    (snap / "manifest.json").write_text(json.dumps(doc), encoding="utf-8")
    from app.advisory.signing import sign_manifest

    _, public = generate_keypair()
    private, public = generate_keypair()
    sign_manifest(snap, private)
    keys = trust(tmp_path / "data" / "advisory" / "trusted_keys.txt", public)
    store = AdvisoryStore(tmp_path / "data")
    status = store.install(zip_dir(snap, tmp_path / "s.zip"), keys)
    assert status.age_days is not None and store.status().installed


def test_builder_rejects_a_built_at_that_is_not_a_timestamp(tmp_path: Path) -> None:
    key = tmp_path / "k.private"
    key.write_text(base64.b64encode(generate_keypair()[0]).decode("ascii"), encoding="ascii")
    code = advisory_build.main(
        [
            "--osv",
            str(Path(__file__).parent / "advisory_fixtures" / "osv_dump"),
            "--out",
            str(tmp_path / "o"),
            "--version",
            "1",
            "--key",
            str(key),
            "--built-at",
            "soon",
        ]
    )
    assert code == 2 and not (tmp_path / "o").exists()


# I4 -------------------------------------------------------------------------------------------
def test_a_second_store_instance_sees_reimport_and_removal(tmp_path: Path) -> None:
    first, archive, keys = _installed(tmp_path)
    first.install(archive, keys)
    assert first.lookup("PyPI", "django", "3.2.10")
    other = AdvisoryStore(tmp_path / "data")
    snap2, public2 = make_snapshot(
        tmp_path / "snap2", [advisory("GHSA-2", pkg("PyPI", "flask", "1.0", "1.1"))]
    )
    trust(keys, public2)
    other.install(zip_dir(snap2, tmp_path / "s2.zip"), keys)
    assert first.lookup("PyPI", "flask", "1.0.5")  # no "failed verification" from a stale reader
    other.remove()
    assert first.lookup("PyPI", "django", "3.2.10") is None


# I5 -------------------------------------------------------------------------------------------
def test_oversized_manifest_is_rejected_before_it_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, archive, keys = _installed(tmp_path)
    from app.advisory import store as store_module

    monkeypatch.setattr(store_module, "MAX_MANIFEST_BYTES", 100)
    with pytest.raises(SnapshotError, match="size"):
        store.install(archive, keys)


def test_signature_is_checked_before_shards_are_extracted(tmp_path: Path) -> None:
    store, archive, keys = _installed(tmp_path)
    _, other_public = generate_keypair()
    trust(keys, other_public)  # the real signer is no longer trusted
    extracted: list[str] = []
    real = zipfile.ZipFile.open

    def spy(self, name, *a, **k):  # type: ignore[no-untyped-def]
        extracted.append(getattr(name, "filename", name))
        return real(self, name, *a, **k)

    zipfile.ZipFile.open = spy  # type: ignore[method-assign]
    try:
        with pytest.raises(SnapshotError, match="not trusted"):
            store.install(archive, keys)
    finally:
        zipfile.ZipFile.open = real  # type: ignore[method-assign]
    assert not [n for n in extracted if str(n).startswith("shards/")]


def test_shard_missing_from_the_manifest_is_rejected(tmp_path: Path) -> None:
    store, archive, keys = _installed(tmp_path)
    with zipfile.ZipFile(archive, "a") as zf:
        zf.writestr("shards/pypi/zz.jsonl", "x\n")
    with pytest.raises(SnapshotError, match="unexpected|manifest"):
        store.install(archive, keys)


# I6 -------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "text",
    [
        pytest.param('{"id":"X","affected":5}', id="affected-int"),
        pytest.param(
            '{"id":"X","affected":[{"package":{"ecosystem":"npm","name":"a"},"versions":5}]}',
            id="versions-int",
        ),
        pytest.param("[" * 100000, id="deeply-nested"),
    ],
)
def test_parse_osv_turns_malformed_shapes_into_parse_errors(text: str) -> None:
    with pytest.raises(AdvisoryParseError):
        parse_osv(text)


def test_builder_skips_a_record_with_a_lone_surrogate_and_builds_the_rest(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import shutil

    dump = tmp_path / "dump"
    shutil.copytree(Path(__file__).parent / "advisory_fixtures" / "osv_dump", dump)
    (dump / "PyPI" / "bad.json").write_text(
        '{"id":"BAD-1","summary":"\\ud800","affected":[{"package":{"ecosystem":"PyPI","name":"x"},'
        '"versions":["1"]}]}',
        encoding="utf-8",
    )
    key = tmp_path / "k.private"
    key.write_text(base64.b64encode(generate_keypair()[0]).decode("ascii"), encoding="ascii")
    code = advisory_build.main(
        ["--osv", str(dump), "--out", str(tmp_path / "o"), "--version", "1", "--key", str(key)]
    )
    assert code == 0
    assert "1 unreadable" in capsys.readouterr().out


# I7 -------------------------------------------------------------------------------------------
def test_corrupt_zip_member_is_a_snapshot_error_and_a_422(
    tmp_path: Path, client: TestClient, repo: StorageRepository
) -> None:
    store, archive, keys = _installed(tmp_path)
    data = bytearray(archive.read_bytes())
    with zipfile.ZipFile(archive) as zf:
        info = zf.getinfo("manifest.json")
    data[info.header_offset + 30 + len(info.filename) + 5] ^= 0xFF  # flip a payload byte
    archive.write_bytes(bytes(data))
    with pytest.raises(SnapshotError):
        store.install(archive, keys)
    trust(repo.root / "advisory" / "trusted_keys.txt", generate_keypair()[1])
    resp = client.post(
        "/api/advisory-snapshot/import", files={"file": ("s.zip", bytes(data), "application/zip")}
    )
    assert resp.status_code == 422


def test_trusted_keys_file_in_utf16_is_a_clear_error_and_bom_is_tolerated(tmp_path: Path) -> None:
    _, public = generate_keypair()
    line = base64.b64encode(public).decode("ascii")
    bad = tmp_path / "k16.txt"
    bad.write_bytes(line.encode("utf-16"))
    with pytest.raises(SnapshotError, match="UTF-8"):
        load_trusted_keys(bad)
    good = tmp_path / "k8.txt"
    good.write_bytes(b"\xef\xbb\xbf" + line.encode("ascii"))
    assert len(load_trusted_keys(good)) == 1


def test_encrypted_zip_member_is_a_snapshot_error(tmp_path: Path) -> None:
    store, archive, keys = _installed(tmp_path)
    raw = bytearray(archive.read_bytes())
    # set the "encrypted" general-purpose flag on every local and central header
    for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        i = 0
        while (i := raw.find(sig, i)) != -1:
            raw[i + off] |= 1
            i += 4
    archive.write_bytes(bytes(raw))
    with pytest.raises(SnapshotError):
        store.install(archive, keys)


# I8 -------------------------------------------------------------------------------------------
def test_an_interrupted_swap_is_recovered(tmp_path: Path) -> None:
    store, archive, keys = _installed(tmp_path)
    store.install(archive, keys)
    root = tmp_path / "data" / "advisory"
    (root / "active").rename(root / "previous")  # crash between the two renames
    fresh = AdvisoryStore(tmp_path / "data")
    assert fresh.status().installed
    assert fresh.lookup("PyPI", "django", "3.2.10")


def test_install_sweeps_leftovers_from_a_crashed_install(tmp_path: Path) -> None:
    store, archive, keys = _installed(tmp_path)
    root = tmp_path / "data" / "advisory"
    (root / "staging-dead").mkdir(parents=True)
    (root / "staging-dead" / "x").write_text("x", encoding="utf-8")
    (root / "upload-dead.zip").write_bytes(b"x")
    store.install(archive, keys)
    assert not list(root.glob("staging-*")) and not list(root.glob("upload-*"))


def test_concurrent_installs_leave_one_valid_snapshot(tmp_path: Path) -> None:
    store, archive, keys = _installed(tmp_path)
    errors: list[BaseException] = []

    def run() -> None:
        try:
            AdvisoryStore(tmp_path / "data").install(archive, keys)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=run) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert store.lookup("PyPI", "django", "3.2.10")
