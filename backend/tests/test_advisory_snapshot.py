"""Sharded advisory snapshot: write, look up, verify, sign."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest

from app.advisory import snapshot
from app.advisory.model import Advisory, AffectedPackage, AffectedRange, Event
from app.advisory.signing import (
    canonical_manifest_bytes,
    generate_keypair,
    key_id,
    load_trusted_keys,
    sign_manifest,
    verify_snapshot,
)
from app.advisory.snapshot import SnapshotError, SnapshotMeta, SnapshotReader, SnapshotWriter

META = SnapshotMeta("2026.12.30", "2026-12-30T00:00:00Z", ("osv",), ("CC-BY-4.0",))


def _pkg(eco: str, name: str, fixed: str = "2.0") -> AffectedPackage:
    rng = AffectedRange("ECOSYSTEM", (Event("introduced", "0"), Event("fixed", fixed)))
    return AffectedPackage(eco, name, f"pkg:x/{name}", (rng,), ())


def _adv(adv_id: str, *packages: AffectedPackage, withdrawn: str = "") -> Advisory:
    return Advisory(
        adv_id,
        (f"CVE-2099-{adv_id[-2:]}",),
        "summary",
        "high",
        "",
        ("CWE-20",),
        "",
        "",
        withdrawn,
        tuple(packages),
        (),
        "osv",
        "CC-BY-4.0",
    )


def _build(dest: Path, advisories: list[Advisory]) -> snapshot.Manifest:
    writer = SnapshotWriter(dest, META)
    for a in advisories:
        writer.add(a)
    return writer.finish()


def test_roundtrip_lookup(tmp_path: Path) -> None:
    _build(
        tmp_path,
        [
            _adv("GHSA-01", _pkg("PyPI", "Django")),
            _adv("GHSA-02", _pkg("npm", "left-pad")),
            _adv("GHSA-03", _pkg("PyPI", "Django"), _pkg("PyPI", "Flask")),
        ],
    )
    reader = SnapshotReader(tmp_path)
    found = reader.lookup("PyPI", "Django")
    assert [a.id for a in found] == ["GHSA-01", "GHSA-03"]
    assert [p.name for p in found[1].packages] == ["Django"]  # only the asked package is kept
    assert reader.lookup("npm", "left-pad")[0].id == "GHSA-02"
    assert reader.lookup("PyPI", "nothing-here") == []
    assert reader.manifest.meta == META
    assert reader.manifest.counts["advisories"] == 3


@pytest.mark.parametrize("spelling", ["PyYAML", "pyyaml", "PYYAML", "py_yaml".replace("_", "")])
def test_lookup_is_name_variant_insensitive(tmp_path: Path, spelling: str) -> None:
    _build(tmp_path, [_adv("GHSA-01", _pkg("PyPI", "PyYAML"))])
    assert [a.id for a in SnapshotReader(tmp_path).lookup("PyPI", spelling)] == ["GHSA-01"]


def test_pypi_separator_variants_find_the_same_shard(tmp_path: Path) -> None:
    _build(tmp_path, [_adv("GHSA-01", _pkg("PyPI", "typing_extensions"))])
    reader = SnapshotReader(tmp_path)
    for spelling in ("typing-extensions", "Typing.Extensions", "typing__extensions"):
        assert len(reader.lookup("PyPI", spelling)) == 1


def test_withdrawn_advisory_is_not_returned(tmp_path: Path) -> None:
    _build(
        tmp_path,
        [
            _adv("GHSA-01", _pkg("PyPI", "a"), withdrawn="2023-01-01T00:00:00Z"),
            _adv("GHSA-02", _pkg("PyPI", "a")),
        ],
    )
    assert [a.id for a in SnapshotReader(tmp_path).lookup("PyPI", "a")] == ["GHSA-02"]


def test_duplicate_package_entries_return_one_advisory(tmp_path: Path) -> None:
    _build(tmp_path, [_adv("GHSA-01", _pkg("PyPI", "a"), _pkg("PyPI", "a"))])
    found = SnapshotReader(tmp_path).lookup("PyPI", "a")
    assert len(found) == 1 and len(found[0].packages) == 1


def test_same_advisory_twice_is_returned_once(tmp_path: Path) -> None:
    _build(tmp_path, [_adv("GHSA-01", _pkg("PyPI", "a")), _adv("GHSA-01", _pkg("PyPI", "a"))])
    assert len(SnapshotReader(tmp_path).lookup("PyPI", "a")) == 1


def test_same_package_name_in_two_ecosystems_stays_separate(tmp_path: Path) -> None:
    _build(
        tmp_path,
        [_adv("GHSA-01", _pkg("PyPI", "requests")), _adv("GHSA-02", _pkg("npm", "requests"))],
    )
    reader = SnapshotReader(tmp_path)
    assert [a.id for a in reader.lookup("PyPI", "requests")] == ["GHSA-01"]
    assert [a.id for a in reader.lookup("npm", "requests")] == ["GHSA-02"]


def test_enrichment_fields_roundtrip(tmp_path: Path) -> None:
    adv = _adv("GHSA-01", _pkg("PyPI", "a"))
    object.__setattr__(adv, "epss", 0.42)
    object.__setattr__(adv, "kev", True)
    _build(tmp_path, [adv])
    got = SnapshotReader(tmp_path).lookup("PyPI", "a")[0]
    assert (got.epss, got.kev, got.cwe, got.aliases) == (0.42, True, ("CWE-20",), adv.aliases)


def test_writer_output_is_reproducible(tmp_path: Path) -> None:
    advs = [_adv("GHSA-02", _pkg("PyPI", "b")), _adv("GHSA-01", _pkg("PyPI", "a"))]
    _build(tmp_path / "one", advs)
    _build(tmp_path / "two", list(reversed(advs)))
    for f in sorted((tmp_path / "one").rglob("*")):
        if f.is_file():
            assert (
                f.read_bytes() == (tmp_path / "two" / f.relative_to(tmp_path / "one")).read_bytes()
            )


def test_shard_hash_mismatch_is_detected(tmp_path: Path) -> None:
    manifest = _build(tmp_path, [_adv("GHSA-01", _pkg("PyPI", "a"))])
    shard = tmp_path / next(iter(manifest.shards))
    data = bytearray(shard.read_bytes())
    data[5] ^= 0x01
    shard.write_bytes(bytes(data))
    with pytest.raises(SnapshotError, match="shards/pypi"):
        SnapshotReader(tmp_path).lookup("PyPI", "a")


def test_truncated_snapshot_fails_verify_all(tmp_path: Path) -> None:
    manifest = _build(
        tmp_path, [_adv("GHSA-01", _pkg("PyPI", "a")), _adv("GHSA-02", _pkg("npm", "b"))]
    )
    victim = sorted(manifest.shards)[0]
    (tmp_path / victim).unlink()
    with pytest.raises(SnapshotError, match=victim.replace("\\", "/")):
        SnapshotReader(tmp_path).verify_all()


def test_shortened_shard_fails_verify_all(tmp_path: Path) -> None:
    manifest = _build(tmp_path, [_adv("GHSA-01", _pkg("PyPI", "a"))])
    victim = tmp_path / next(iter(manifest.shards))
    victim.write_bytes(victim.read_bytes()[:-10])
    with pytest.raises(SnapshotError):
        SnapshotReader(tmp_path).verify_all()


def test_missing_manifest_is_a_clear_error(tmp_path: Path) -> None:
    with pytest.raises(SnapshotError, match="manifest"):
        SnapshotReader(tmp_path)


def test_unrelated_package_in_same_shard_is_filtered_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(snapshot, "shard_path", lambda eco, name: "shards/pypi/00.jsonl")
    _build(tmp_path, [_adv("GHSA-01", _pkg("PyPI", "a")), _adv("GHSA-02", _pkg("PyPI", "b"))])
    reader = SnapshotReader(tmp_path)
    assert [a.id for a in reader.lookup("PyPI", "a")] == ["GHSA-01"]
    assert [a.id for a in reader.lookup("PyPI", "b")] == ["GHSA-02"]


def _signed(tmp_path: Path) -> tuple[Path, bytes, bytes]:
    _build(tmp_path, [_adv("GHSA-01", _pkg("PyPI", "a"))])
    private, public = generate_keypair()
    sign_manifest(tmp_path, private)
    return tmp_path, private, public


def test_sign_and_verify_roundtrip(tmp_path: Path) -> None:
    snap, _private, public = _signed(tmp_path)
    assert verify_snapshot(snap, {key_id(public): public}) == key_id(public)


def test_tampered_manifest_fails_verification(tmp_path: Path) -> None:
    snap, _private, public = _signed(tmp_path)
    manifest = snap / "manifest.json"
    manifest.write_text(
        manifest.read_text(encoding="utf-8").replace("2026.12.30", "2099.01.01"), encoding="utf-8"
    )
    with pytest.raises(SnapshotError, match="signature"):
        verify_snapshot(snap, {key_id(public): public})


def test_whitespace_only_manifest_change_still_verifies(tmp_path: Path) -> None:
    snap, _private, public = _signed(tmp_path)
    import json

    manifest = snap / "manifest.json"
    manifest.write_text(
        json.dumps(json.loads(manifest.read_text(encoding="utf-8"))), encoding="utf-8"
    )
    assert verify_snapshot(snap, {key_id(public): public})
    assert canonical_manifest_bytes(manifest).startswith(b"{")


def test_unknown_key_id_is_rejected(tmp_path: Path) -> None:
    snap, _private, _public = _signed(tmp_path)
    _other_private, other_public = generate_keypair()
    with pytest.raises(SnapshotError, match="not trusted"):
        verify_snapshot(snap, {key_id(other_public): other_public})


def test_missing_signature_is_rejected(tmp_path: Path) -> None:
    _build(tmp_path, [_adv("GHSA-01", _pkg("PyPI", "a"))])
    with pytest.raises(SnapshotError, match="signature"):
        verify_snapshot(tmp_path, {})


def test_signature_from_another_key_with_a_forged_key_id_is_rejected(tmp_path: Path) -> None:
    snap, _private, public = _signed(tmp_path)
    other_private, _other_public = generate_keypair()
    sign_manifest(snap, other_private)
    (snap / "manifest.keyid").write_text(key_id(public), encoding="utf-8")
    with pytest.raises(SnapshotError, match="signature"):
        verify_snapshot(snap, {key_id(public): public})


def test_load_trusted_keys_skips_comments_and_blank_lines(tmp_path: Path) -> None:
    _private, public = generate_keypair()
    keys = tmp_path / "keys.txt"
    keys.write_text(
        f"# release key\n\n{base64.b64encode(public).decode()}  # inline note\n", encoding="utf-8"
    )
    assert load_trusted_keys(keys) == {key_id(public): public}


def test_load_trusted_keys_rejects_garbage(tmp_path: Path) -> None:
    keys = tmp_path / "keys.txt"
    keys.write_text("not base64 !!!\n", encoding="utf-8")
    with pytest.raises(SnapshotError, match="key"):
        load_trusted_keys(keys)


def test_a_shard_is_read_and_verified_once_for_many_lookups(tmp_path: Path) -> None:
    from tests.advisory_helpers import advisory, make_snapshot, pkg

    snap, _ = make_snapshot(
        tmp_path / "snap", [advisory(f"GHSA-{i}", pkg("PyPI", f"pkg-{i}")) for i in range(40)]
    )
    reader = SnapshotReader(snap)
    reads: list[str] = []
    real = reader._shard_bytes
    reader._shard_bytes = lambda rel: (reads.append(rel), real(rel))[1]  # type: ignore[method-assign]
    for _ in range(3):
        for i in range(40):
            assert len(reader.lookup("PyPI", f"pkg-{i}")) == 1
    assert len(reads) == len(set(reads)) <= 40  # one read per shard, never per lookup
