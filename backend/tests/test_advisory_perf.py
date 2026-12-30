"""Phase 1 performance gate: a 200,000-advisory snapshot installs in under 5 minutes and a single
package lookup takes under 50 ms. Slow, so it only runs with `-m slow` (`pytest -m slow -s`)."""

from __future__ import annotations

import random
import time
from pathlib import Path

import pytest

from app.advisory.signing import generate_keypair, sign_manifest
from app.advisory.snapshot import SnapshotMeta, SnapshotWriter
from app.advisory.store import AdvisoryStore
from tests.advisory_helpers import advisory, iso, pkg, trust, zip_dir

pytestmark = pytest.mark.slow

ECOSYSTEMS = ["PyPI", "npm", "Maven", "Go", "crates.io", "RubyGems", "NuGet", "Debian"]
ADVISORIES = 200_000
MAX_INSTALL_SECONDS = 300
MAX_LOOKUP_MS = 50


def test_install_and_lookup_speed_at_200k_advisories(
    tmp_path: Path, request: pytest.FixtureRequest
) -> None:
    if "slow" not in (request.config.getoption("markexpr") or ""):
        pytest.skip("slow: run with `pytest -m slow -s tests/test_advisory_perf.py`")
    snap = tmp_path / "snap"
    meta = SnapshotMeta("perf", iso(), ("synthetic",), ("test",))
    writer = SnapshotWriter(snap, meta)
    started = time.monotonic()
    for i in range(ADVISORIES):
        eco = ECOSYSTEMS[i % len(ECOSYSTEMS)]
        writer.add(
            advisory(f"GHSA-perf-{i:06d}", pkg(eco, f"package-{i}", "0", f"{i % 9 + 2}.0.0"))
        )
    manifest = writer.finish()
    private, public = generate_keypair()
    sign_manifest(snap, private)
    archive = zip_dir(snap, tmp_path / "snap.zip")
    build_seconds = time.monotonic() - started

    data = tmp_path / "data"
    keys = trust(data / "advisory" / "trusted_keys.txt", public)
    store = AdvisoryStore(data)
    started = time.monotonic()
    status = store.install(archive, keys)
    install_seconds = time.monotonic() - started
    assert status.counts is not None and status.counts["advisories"] == ADVISORIES

    rng = random.Random(7)  # noqa: S311  (benchmark sampling, not cryptography)
    timings = []
    for _ in range(100):
        i = rng.randrange(ADVISORIES)
        eco = ECOSYSTEMS[i % len(ECOSYSTEMS)]
        started = time.monotonic()
        found = store.lookup(eco, f"package-{i}", "1.0.0")
        timings.append((time.monotonic() - started) * 1000)
        assert found and found[0].advisory_id == f"GHSA-perf-{i:06d}"
    average_ms = sum(timings) / len(timings)
    print(
        f"\nPERF advisories={ADVISORIES} shards={len(manifest.shards)} "
        f"archive_mb={archive.stat().st_size / 1e6:.0f} build_s={build_seconds:.1f} "
        f"install_s={install_seconds:.1f} lookup_avg_ms={average_ms:.2f} lookup_max_ms={max(timings):.2f}"
    )
    assert install_seconds < MAX_INSTALL_SECONDS
    assert average_ms < MAX_LOOKUP_MS
