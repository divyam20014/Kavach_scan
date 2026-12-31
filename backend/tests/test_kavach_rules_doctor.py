"""`kavach rules` and `kavach doctor`."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import pytest

from app.codeguard.rules import RULES
from app.kavach import doctor
from app.kavach_cli import main
from app.ruleengine.engine import default_rules
from tests.advisory_helpers import advisory, make_snapshot, pkg, trust, zip_dir


def snapshot(tmp_path: Path) -> Path:
    from app.advisory.store import AdvisoryStore

    snap, public = make_snapshot(
        tmp_path / "snap", [advisory("GHSA-0001", pkg("PyPI", "x", "0", "9"))]
    )
    keys = trust(tmp_path / "data" / "advisory" / "trusted_keys.txt", public)
    AdvisoryStore(tmp_path / "data").install(zip_dir(snap, tmp_path / "snap.zip"), keys)
    return tmp_path / "data"


def test_rules_lists_every_rule(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules", "--json"]) == 0
    items = json.loads(capsys.readouterr().out)
    ids = [i["id"] for i in items]
    assert ids == sorted(ids)
    assert {r.id for r in RULES} <= set(ids)
    assert {f"KV-R-{r.id}" for r in default_rules()} <= set(ids)
    assert all(
        {"id", "title", "severity", "confidence", "languages", "source"} <= set(i) for i in items
    )
    assert {i["source"] for i in items} == {"codeguard", "rule-engine"}


def test_rules_text_output_has_one_line_per_rule(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules"]) == 0
    lines = [ln for ln in capsys.readouterr().out.splitlines() if ln.strip()]
    assert len(lines) == len(RULES) + len(default_rules())


def test_doctor_passes_on_a_clean_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["doctor", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "config" in out and "grammar" in out and "kavach" in out


def test_doctor_reports_a_bad_config(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / ".kavach.json").write_text('{"fail_open": 1}', encoding="utf-8")
    assert main(["doctor", str(tmp_path)]) == 1
    assert "fail_open" in capsys.readouterr().out


def test_doctor_with_missing_snapshot_dir_exits_1(tmp_path: Path) -> None:
    assert main(["doctor", str(tmp_path), "--advisory-data-dir", str(tmp_path / "nope")]) == 1


def test_doctor_with_a_good_snapshot_exits_0(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data = snapshot(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    assert main(["doctor", str(repo), "--advisory-data-dir", str(data)]) == 0
    assert "snapshot" in capsys.readouterr().out


def test_doctor_stale_snapshot_is_a_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = snapshot(tmp_path)
    monkeypatch.setattr(doctor, "STALE_AFTER_DAYS", -1)
    repo = tmp_path / "repo"
    repo.mkdir()
    code, lines = doctor.run(repo, data)
    assert code == 0 and any(ln.startswith("warning") and "stale" in ln for ln in lines)


def test_doctor_does_not_touch_the_network(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def deny(*_a: Any, **_k: Any) -> None:
        raise AssertionError("network used")

    monkeypatch.setattr(socket.socket, "connect", deny)
    assert main(["doctor", str(tmp_path)]) == 0
