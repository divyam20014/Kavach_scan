"""Build small signed advisory snapshots for the store and API tests."""

from __future__ import annotations

import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.advisory.model import Advisory, AffectedPackage, AffectedRange, Event
from app.advisory.signing import generate_keypair, key_id, sign_manifest
from app.advisory.snapshot import SnapshotMeta, SnapshotWriter


def pkg(eco: str, name: str, introduced: str = "3.2", fixed: str = "3.2.20") -> AffectedPackage:
    rng = AffectedRange("ECOSYSTEM", (Event("introduced", introduced), Event("fixed", fixed)))
    return AffectedPackage(eco, name, f"pkg:x/{name}", (rng,), ())


def advisory(
    adv_id: str, *packages: AffectedPackage, epss: float | None = None, kev: bool = False
) -> Advisory:
    return Advisory(
        adv_id,
        ("CVE-2099-0001",),
        "summary",
        "high",
        "",
        ("CWE-20",),
        "",
        "",
        "",
        tuple(packages),
        (),
        "osv",
        "CC-BY-4.0",
        epss,
        kev,
    )


def iso(days_ago: int = 0) -> str:
    return (datetime.now(UTC) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_snapshot(
    dest: Path,
    advisories: list[Advisory],
    *,
    version: str = "2026.12.30",
    built_days_ago: int = 0,
    private: bytes | None = None,
) -> tuple[Path, bytes]:
    """Write a signed snapshot directory; returns `(directory, public key)`."""
    writer = SnapshotWriter(
        dest, SnapshotMeta(version, iso(built_days_ago), ("osv",), ("CC-BY-4.0",))
    )
    for a in advisories:
        writer.add(a)
    writer.finish()
    if private is None:
        private, public = generate_keypair()
    else:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        public = (
            Ed25519PrivateKey.from_private_bytes(private)
            .public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        )
    sign_manifest(dest, private)
    return dest, public


def zip_dir(directory: Path, archive: Path, *, prefix: str = "") -> Path:
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in sorted(directory.rglob("*")):
            if f.is_file():
                zf.write(f, prefix + f.relative_to(directory).as_posix())
    return archive


def trust(keys_file: Path, *public_keys: bytes) -> Path:
    import base64

    keys_file.parent.mkdir(parents=True, exist_ok=True)
    keys_file.write_text(
        "\n".join(base64.b64encode(k).decode("ascii") for k in public_keys) + "\n", encoding="ascii"
    )
    return keys_file


__all__ = ["advisory", "iso", "key_id", "make_snapshot", "pkg", "trust", "zip_dir"]
