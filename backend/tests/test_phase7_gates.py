"""Exit gates for Phase 7: the kavach command agrees with the CI command and stays offline."""

from __future__ import annotations

import json
import socket
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from bench.datasets import (  # noqa: E402
    DEPENDENCY_USE_CASES,
    seed_dependency_use_repo,
    seed_rules_repo,
    seed_triage_repo,
)

from app.__main__ import main as app_main  # noqa: E402
from app.advisory.store import AdvisoryStore  # noqa: E402
from app.kavach_cli import main  # noqa: E402
from tests.advisory_helpers import advisory, make_snapshot, pkg, trust, zip_dir  # noqa: E402


def findings(path: Path) -> list[dict[str, Any]]:
    return json.loads(path.read_text(encoding="utf-8"))["findings"]


@pytest.mark.parametrize("seeder", [seed_triage_repo, seed_rules_repo])
def test_kavach_scan_and_codeguard_ci_agree_on_the_seeded_repos(
    tmp_path: Path, seeder: Any
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    seeder(repo)
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    code_a = main(["scan", str(repo), "--no-triage", "--json", str(a)])
    code_b = app_main(["codeguard-ci", str(repo), "--no-triage", "--json", str(b)])
    assert code_a == code_b
    assert [f["fingerprint"] for f in findings(a)] == [f["fingerprint"] for f in findings(b)]
    assert findings(a)


def test_dependency_findings_from_a_snapshot_in_the_cli(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cases = seed_dependency_use_repo(repo)
    advs = [
        advisory(f"GHSA-{i:04d}", pkg(e, n, "0", "999.0.0"))
        for i, (e, n, _v, _s) in enumerate(DEPENDENCY_USE_CASES)
    ]
    snap, public = make_snapshot(tmp_path / "snap", advs)
    keys = trust(tmp_path / "data" / "advisory" / "trusted_keys.txt", public)
    AdvisoryStore(tmp_path / "data").install(zip_dir(snap, tmp_path / "snap.zip"), keys)
    out = tmp_path / "o.json"
    main(
        [
            "scan",
            str(repo),
            "--engines",
            "dependencies",
            "--advisory-data-dir",
            str(tmp_path / "data"),
            "--json",
            str(out),
        ]
    )
    shown = {
        f["extra"]["package"].lower(): f for f in findings(out) if f["engine"] == "dependencies"
    }
    assert shown
    for _eco, name, _ver, state in cases:
        if state == "not_imported_in_scope":
            assert name.lower() not in shown, name
        elif state == "imported":
            assert name.lower() in shown, name
    assert {f["severity"] for f in shown.values()} == {"high"}


def test_init_then_scan_round_trip(tmp_path: Path) -> None:
    seed_triage_repo(tmp_path)
    assert main(["init", str(tmp_path), "--with", "pre-commit"]) == 0
    assert main(["scan", str(tmp_path), "--quiet"]) in (0, 1)


def test_no_network_in_any_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def deny(*_a: Any, **_k: Any) -> None:
        raise AssertionError("network used")

    monkeypatch.setattr(socket.socket, "connect", deny)
    seed_triage_repo(tmp_path)
    assert main(["init", str(tmp_path)]) == 0
    assert main(["scan", str(tmp_path), "--engines", "injection", "--quiet"]) in (0, 1)
    assert main(["rules"]) == 0
    assert main(["doctor", str(tmp_path)]) == 0


def test_old_command_still_works(tmp_path: Path) -> None:
    seed_triage_repo(tmp_path)
    assert app_main(["codeguard-ci", str(tmp_path), "--engines", "injection"]) in (0, 1)
