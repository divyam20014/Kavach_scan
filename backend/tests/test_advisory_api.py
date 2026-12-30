"""HTTP routes for the advisory snapshot."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.core.settings import RuntimeSettings
from app.main import create_app
from app.storage.integrity import check_integrity
from app.storage.repository import StorageRepository
from tests.advisory_helpers import advisory, make_snapshot, pkg, trust, zip_dir
from tests.conftest import LOCAL_BASE_URL


def _archive(tmp_path: Path, name: str = "snap") -> tuple[Path, bytes]:
    snap, public = make_snapshot(tmp_path / name, [advisory("GHSA-01", pkg("PyPI", "Django"))])
    return zip_dir(snap, tmp_path / f"{name}.zip"), public


def _upload(client: TestClient, archive: Path):  # type: ignore[no-untyped-def]
    return client.post(
        "/api/advisory-snapshot/import",
        files={"file": (archive.name, archive.read_bytes(), "application/zip")},
    )


def test_status_when_empty(client: TestClient) -> None:
    body = client.get("/api/advisory-snapshot").json()
    assert body["installed"] is False and body["counts"] == {}


def test_import_then_status_then_delete(
    client: TestClient, repo: StorageRepository, tmp_path: Path
) -> None:
    archive, public = _archive(tmp_path)
    trust(repo.root / "advisory" / "trusted_keys.txt", public)
    resp = _upload(client, archive)
    assert resp.status_code == 201
    assert resp.json()["installed"] is True and resp.json()["snapshot_version"] == "2026.12.30"
    assert client.get("/api/advisory-snapshot").json()["counts"]["advisories"] == 1
    audit = client.get("/api/audit").json()["items"]
    assert any(e["action"] == "advisory_snapshot_imported" for e in audit)
    assert client.delete("/api/advisory-snapshot").status_code == 204
    assert client.get("/api/advisory-snapshot").json()["installed"] is False
    assert any(
        e["action"] == "advisory_snapshot_removed" for e in client.get("/api/audit").json()["items"]
    )


def test_import_without_trusted_keys_is_refused_with_instructions(
    client: TestClient, tmp_path: Path
) -> None:
    archive, _public = _archive(tmp_path)
    resp = _upload(client, archive)
    assert resp.status_code == 422
    assert "trusted keys" in resp.json()["error"]["message"]
    assert client.get("/api/advisory-snapshot").json()["installed"] is False


def test_import_with_wrong_key_is_rejected(
    client: TestClient, repo: StorageRepository, tmp_path: Path
) -> None:
    archive, _public = _archive(tmp_path)
    _other, other_public = _archive(tmp_path, "other")
    trust(repo.root / "advisory" / "trusted_keys.txt", other_public)
    resp = _upload(client, archive)
    assert resp.status_code == 422
    assert "not trusted" in resp.json()["error"]["message"]


def test_import_rejects_a_non_zip_upload(client: TestClient, repo: StorageRepository) -> None:
    _snap, public = make_snapshot(repo.root.parent / "k", [])
    trust(repo.root / "advisory" / "trusted_keys.txt", public)
    resp = client.post(
        "/api/advisory-snapshot/import", files={"file": ("x.zip", b"plain text", "application/zip")}
    )
    assert resp.status_code == 422


def test_installed_snapshot_does_not_upset_the_storage_integrity_check(
    client: TestClient, repo: StorageRepository, tmp_path: Path
) -> None:
    archive, public = _archive(tmp_path)
    trust(repo.root / "advisory" / "trusted_keys.txt", public)
    assert _upload(client, archive).status_code == 201
    report = check_integrity(repo, repair=False)
    assert report.ok, report.issues


def test_routes_are_loopback_only_like_the_rest(settings: RuntimeSettings) -> None:
    app = create_app(settings)
    remote = TestClient(app, base_url=LOCAL_BASE_URL, client=("192.168.1.20", 50000))
    assert remote.get("/api/advisory-snapshot").status_code == 403
    assert remote.post("/api/advisory-snapshot/import").status_code == 403
    assert remote.delete("/api/advisory-snapshot").status_code == 403
