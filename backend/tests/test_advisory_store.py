"""The advisory store: install a signed snapshot archive, report status, look up affected versions."""

from __future__ import annotations

import stat
import zipfile
from pathlib import Path

import pytest

from app.advisory import store as store_module
from app.advisory.snapshot import SnapshotError
from app.advisory.store import AdvisoryStore
from tests.advisory_helpers import advisory, make_snapshot, pkg, trust, zip_dir

DJANGO = advisory("GHSA-01", pkg("PyPI", "Django"), epss=0.42, kev=True)


def _installed(tmp_path: Path, advisories=None, **kw):  # type: ignore[no-untyped-def]
    data = tmp_path / "data"
    snap, public = make_snapshot(tmp_path / "snap", advisories or [DJANGO], **kw)
    archive = zip_dir(snap, tmp_path / "snap.zip")
    keys = trust(data / "advisory" / "trusted_keys.txt", public)
    store = AdvisoryStore(data)
    return store, archive, keys, public


def test_lookup_returns_none_without_snapshot(tmp_path: Path) -> None:
    store = AdvisoryStore(tmp_path / "data")
    assert store.lookup("PyPI", "Django", "3.2.10") is None
    assert store.status().installed is False


def test_lookup_matches_affected_and_excludes_fixed_version(tmp_path: Path) -> None:
    store, archive, keys, _ = _installed(tmp_path)
    store.install(archive, keys)
    assert [m.advisory_id for m in store.lookup("PyPI", "Django", "3.2.10") or []] == ["GHSA-01"]
    assert store.lookup("PyPI", "Django", "3.2.20") == []
    assert store.lookup("PyPI", "Django", "3.1.9") == []  # below the introduced version
    assert store.lookup("PyPI", "Flask", "1.0") == []


def test_matches_carry_fixed_versions_epss_kev_and_license(tmp_path: Path) -> None:
    store, archive, keys, _ = _installed(tmp_path)
    store.install(archive, keys)
    match = (store.lookup("PyPI", "django", "3.2.10") or [])[0]
    assert match.fixed_versions == ("3.2.20",)
    assert (match.epss, match.kev) == (0.42, True)
    assert (match.license, match.source) == ("CC-BY-4.0", "osv")
    assert match.aliases == ("CVE-2099-0001",) and match.severity == "high"


def test_unparseable_version_is_unknown_not_clean(tmp_path: Path) -> None:
    store, archive, keys, _ = _installed(tmp_path)
    store.install(archive, keys)
    assert store.lookup("PyPI", "Django", "not-a-version") == []
    assert store.last_unknown == 1
    assert store.lookup("PyPI", "Django", "3.2.10") != []
    assert store.last_unknown == 0


def test_status_after_install(tmp_path: Path) -> None:
    store, archive, keys, public = _installed(tmp_path)
    status = store.install(archive, keys)
    assert status.installed and status.snapshot_version == "2026.12.30"
    assert status.counts["advisories"] == 1
    assert status.licenses == ("CC-BY-4.0",)
    assert status.key_id and status.age_days == 0 and status.stale is False
    assert store.status() == status


def test_staleness_flag_after_threshold(tmp_path: Path) -> None:
    store, archive, keys, _ = _installed(tmp_path, built_days_ago=31)
    status = store.install(archive, keys)
    assert status.age_days == 31 and status.stale is True
    assert AdvisoryStore(tmp_path / "data", stale_after_days=60).status().stale is False


def test_install_accepts_an_archive_with_one_top_level_folder(tmp_path: Path) -> None:
    data = tmp_path / "data"
    snap, public = make_snapshot(tmp_path / "snap", [DJANGO])
    archive = zip_dir(snap, tmp_path / "snap.zip", prefix="2026.12.30/")
    keys = trust(data / "advisory" / "trusted_keys.txt", public)
    assert AdvisoryStore(data).install(archive, keys).installed


def test_failed_install_keeps_previous_snapshot(tmp_path: Path) -> None:
    store, archive, keys, public = _installed(tmp_path)
    store.install(archive, keys)
    bad_dir, _ = make_snapshot(
        tmp_path / "bad", [advisory("GHSA-02", pkg("PyPI", "Flask"))], version="2027.01.01"
    )
    shard = next((bad_dir / "shards").rglob("*.jsonl"))
    shard.write_bytes(shard.read_bytes() + b"x")  # no longer matches the signed manifest hash
    other_archive = zip_dir(bad_dir, tmp_path / "bad.zip")
    trust(keys, public)  # the bad snapshot is signed by a different key as well
    with pytest.raises(SnapshotError):
        store.install(other_archive, keys)
    assert store.status().snapshot_version == "2026.12.30"
    assert [m.advisory_id for m in store.lookup("PyPI", "Django", "3.2.10") or []] == ["GHSA-01"]
    assert not [
        p for p in (tmp_path / "data" / "advisory").iterdir() if p.name.startswith("staging")
    ]


def test_install_with_a_tampered_shard_signed_by_a_trusted_key_is_rejected(tmp_path: Path) -> None:
    store, _archive, keys, public = _installed(tmp_path)
    snap = tmp_path / "snap"
    shard = next((snap / "shards").rglob("*.jsonl"))
    shard.write_bytes(shard.read_bytes().replace(b"GHSA-01", b"GHSA-99"))
    with pytest.raises(SnapshotError, match="shards/"):
        store.install(zip_dir(snap, tmp_path / "tampered.zip"), keys)
    assert store.status().installed is False


def test_install_rejects_an_untrusted_signer(tmp_path: Path) -> None:
    store, archive, keys, _public = _installed(tmp_path)
    _snap, other_public = make_snapshot(tmp_path / "other", [DJANGO])
    trust(keys, other_public)
    with pytest.raises(SnapshotError, match="not trusted"):
        store.install(archive, keys)


def test_install_without_a_trusted_keys_file_explains_how_to_add_one(tmp_path: Path) -> None:
    store, archive, _keys, _ = _installed(tmp_path)
    missing = tmp_path / "data" / "advisory" / "nope.txt"
    with pytest.raises(SnapshotError, match="trusted keys"):
        store.install(archive, missing)


def _evil_zip(path: Path, name: str, data: bytes = b"x", *, symlink: bool = False) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        info = zipfile.ZipInfo(name)
        if symlink:
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, data)
    return path


@pytest.mark.parametrize(
    "name",
    [
        "../evil.txt",
        "shards/../../evil.txt",
        "/abs/evil.txt",
        "C:/evil.txt",
        "shards\\..\\..\\evil.txt",
    ],
)
def test_install_rejects_zip_slip_and_absolute_names(tmp_path: Path, name: str) -> None:
    store, _archive, keys, _ = _installed(tmp_path)
    with pytest.raises(SnapshotError):
        store.install(_evil_zip(tmp_path / "evil.zip", name), keys)
    assert not (tmp_path / "evil.txt").exists() and not (tmp_path / "data" / "evil.txt").exists()
    assert not (tmp_path.parent / "evil.txt").exists()


def test_install_rejects_symlink_members(tmp_path: Path) -> None:
    store, _archive, keys, _ = _installed(tmp_path)
    with pytest.raises(SnapshotError, match="link"):
        store.install(
            _evil_zip(tmp_path / "link.zip", "manifest.json", b"/etc/passwd", symlink=True), keys
        )


def test_install_rejects_unexpected_file_types(tmp_path: Path) -> None:
    store, _archive, keys, _ = _installed(tmp_path)
    with pytest.raises(SnapshotError, match="unexpected"):
        store.install(_evil_zip(tmp_path / "x.zip", "run.exe"), keys)


def test_install_rejects_oversize_archive(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store, archive, keys, _ = _installed(tmp_path)
    monkeypatch.setattr(store_module, "MAX_SNAPSHOT_BYTES", 100)
    with pytest.raises(SnapshotError, match="size"):
        store.install(archive, keys)


def test_install_rejects_a_zip_that_is_not_a_zip(tmp_path: Path) -> None:
    store, _archive, keys, _ = _installed(tmp_path)
    junk = tmp_path / "junk.zip"
    junk.write_bytes(b"not a zip")
    with pytest.raises(SnapshotError, match="zip"):
        store.install(junk, keys)


def test_remove_deletes_the_active_snapshot(tmp_path: Path) -> None:
    store, archive, keys, _ = _installed(tmp_path)
    store.install(archive, keys)
    store.remove()
    assert store.status().installed is False
    assert store.lookup("PyPI", "Django", "3.2.10") is None
    store.remove()  # removing nothing is not an error


def test_reinstall_replaces_the_snapshot_and_refreshes_lookups(tmp_path: Path) -> None:
    store, archive, keys, public = _installed(tmp_path)
    store.install(archive, keys)
    assert store.lookup("PyPI", "Flask", "1.0") == []
    snap2, _ = make_snapshot(
        tmp_path / "snap2",
        [advisory("GHSA-02", pkg("PyPI", "Flask", "0", "2.0"))],
        version="2027.01.01",
    )
    # sign with the same key so the trusted-keys file still applies
    from app.advisory.signing import generate_keypair, sign_manifest
    from tests.advisory_helpers import key_id  # noqa: F401

    private, public2 = generate_keypair()
    sign_manifest(snap2, private)
    trust(keys, public, public2)
    status = store.install(zip_dir(snap2, tmp_path / "snap2.zip"), keys)
    assert status.snapshot_version == "2027.01.01"
    assert [m.advisory_id for m in store.lookup("PyPI", "Flask", "1.0") or []] == ["GHSA-02"]
    assert store.lookup("PyPI", "Django", "3.2.10") == []
