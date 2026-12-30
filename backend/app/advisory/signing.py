"""Ed25519 signing of a snapshot manifest. The manifest lists every shard's hash, so one
signature covers the whole snapshot. Verification needs only the operator's trusted keys."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from app.advisory.snapshot import MANIFEST, SnapshotError

SIGNATURE = "manifest.sig"
KEY_ID = "manifest.keyid"


def generate_keypair() -> tuple[bytes, bytes]:
    """`(private, public)` raw 32-byte Ed25519 keys."""
    private = Ed25519PrivateKey.generate()
    return (
        private.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        ),
        private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ),
    )


def key_id(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()[:16]


def canonical_manifest_bytes(manifest_path: Path) -> bytes:
    """The manifest re-serialised with sorted keys and no whitespace (formatting never matters)."""
    try:
        doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SnapshotError(f"cannot read {manifest_path.name}: {exc}") from exc
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def sign_manifest(snapshot_dir: Path, private_key: bytes) -> None:
    key = Ed25519PrivateKey.from_private_bytes(private_key)
    signature = key.sign(canonical_manifest_bytes(snapshot_dir / MANIFEST))
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    (snapshot_dir / SIGNATURE).write_text(
        base64.b64encode(signature).decode("ascii"), encoding="ascii"
    )
    (snapshot_dir / KEY_ID).write_text(key_id(public), encoding="ascii")


def load_trusted_keys(path: Path) -> dict[str, bytes]:
    """One base64 public key per line; `#` starts a comment. Keyed by key id."""
    keys: dict[str, bytes] = {}
    try:
        text = path.read_text(encoding="utf-8-sig")  # a BOM is common from Windows editors
    except UnicodeDecodeError:
        raise SnapshotError(
            f"trusted keys file {path.name} must be plain text in UTF-8 (not UTF-16)"
        ) from None
    for number, line in enumerate(text.splitlines(), 1):
        text = line.split("#", 1)[0].strip()
        if not text:
            continue
        try:
            raw = base64.b64decode(text, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise SnapshotError(f"{path.name} line {number}: not a base64 key") from exc
        if len(raw) != 32:
            raise SnapshotError(f"{path.name} line {number}: not a 32-byte Ed25519 public key")
        keys[key_id(raw)] = raw
    return keys


def verify_snapshot(snapshot_dir: Path, trusted: dict[str, bytes]) -> str:
    """The id of the trusted key that signed the manifest; `SnapshotError` otherwise."""
    try:
        signature = base64.b64decode(
            (snapshot_dir / SIGNATURE).read_text(encoding="ascii"), validate=True
        )
        signer = (snapshot_dir / KEY_ID).read_text(encoding="ascii").strip()
    except (OSError, binascii.Error, ValueError) as exc:
        raise SnapshotError("the snapshot has no valid manifest signature") from exc
    if signer not in trusted:
        raise SnapshotError(f"the snapshot is signed by key {signer}, which is not trusted")
    try:
        Ed25519PublicKey.from_public_bytes(trusted[signer]).verify(
            signature, canonical_manifest_bytes(snapshot_dir / MANIFEST)
        )
    except InvalidSignature:
        raise SnapshotError("the manifest signature does not match the manifest") from None
    return signer
