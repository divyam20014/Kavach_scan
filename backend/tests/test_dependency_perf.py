"""Phase 2 performance gate: a repository with 50,000 pinned packages in 30 requirements files is
scanned against a 50,000-advisory snapshot in under two minutes and finds exactly the 1,000
vulnerable pins. Slow, so it only runs with `-m slow` (`pytest -m slow -s`)."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from app.advisory.store import AdvisoryStore
from app.scanners.repo_scan.dependency_scanner import scan
from app.scanners.webapp.components import NoCveCatalog
from tests.advisory_helpers import advisory, make_snapshot, pkg, trust, zip_dir

pytestmark = pytest.mark.slow

PACKAGES = 50_000
VULNERABLE = 1_000
FILES = 30
MAX_SCAN_SECONDS = 120


def test_scan_of_50k_packages_against_a_50k_advisory_snapshot(
    tmp_path: Path, request: pytest.FixtureRequest
) -> None:
    if "slow" not in (request.config.getoption("markexpr") or ""):
        pytest.skip("slow: run with `pytest -m slow -s tests/test_dependency_perf.py`")
    advisories = [
        advisory(f"GHSA-dep-{i:06d}", pkg("PyPI", f"pkg-{i}", "0", "2.0.0"))
        for i in range(PACKAGES)
    ]
    snap, public = make_snapshot(tmp_path / "snap", advisories)
    keys = trust(tmp_path / "data" / "advisory" / "trusted_keys.txt", public)
    store = AdvisoryStore(tmp_path / "data")
    store.install(zip_dir(snap, tmp_path / "snap.zip"), keys)

    repo = tmp_path / "repo"
    per_file = PACKAGES // FILES + 1
    for n in range(FILES):
        folder = repo / f"svc{n:02d}"
        folder.mkdir(parents=True)
        lines = []
        for i in range(n * per_file, min(PACKAGES, (n + 1) * per_file)):
            lines.append(f"pkg-{i}=={'1.0.0' if i < VULNERABLE else '3.0.0'}")
        (folder / "requirements.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

    started = time.monotonic()
    findings, packages, _warnings = scan(repo, NoCveCatalog(), advisories=store)
    seconds = time.monotonic() - started
    print(f"\nPERF packages={len(packages)} findings={len(findings)} scan_s={seconds:.1f}")
    assert len(packages) == PACKAGES
    assert len(findings) == VULNERABLE
    assert seconds < MAX_SCAN_SECONDS
