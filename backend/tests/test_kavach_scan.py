"""`kavach scan`: parity with codeguard-ci, config precedence, snapshot scanning, hook modes."""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import sys
import textwrap
import tomllib
from pathlib import Path
from typing import Any

import pytest

from app import __version__
from app.__main__ import main as app_main
from app.kavach_cli import main
from tests.advisory_helpers import advisory, make_snapshot, pkg, trust, zip_dir

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

BUG = """
    import os
    from flask import request
    def a():
        os.system("ls " + request.args["x"])
"""
HAVE_GIT = shutil.which("git") is not None


def put(root: Path, rel: str, text: str = BUG) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(text), encoding="utf-8")


def fps(path: Path) -> list[str]:
    return [f["fingerprint"] for f in json.loads(path.read_text(encoding="utf-8"))["findings"]]


def git(root: Path, *args: str) -> None:
    subprocess.run(  # noqa: S603
        ["git", "-c", "user.email=t@t", "-c", "user.name=t", *args],  # noqa: S607
        cwd=root,
        check=True,
        capture_output=True,
    )


def test_scan_matches_codeguard_ci(tmp_path: Path) -> None:
    put(tmp_path / "r", "app/a.py")
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    r = str(tmp_path / "r")
    code_a = main(["scan", r, "--engines", "injection", "--json", str(a)])
    code_b = app_main(["codeguard-ci", r, "--engines", "injection", "--json", str(b)])
    assert code_a == code_b == 1 and fps(a) == fps(b) and fps(a)


def test_config_supplies_defaults_and_flag_overrides_it(tmp_path: Path) -> None:
    root = tmp_path / "r"
    put(root, "app/a.py")
    (root / ".kavach.json").write_text(
        '{"fail_on": "critical", "engines": ["injection"]}', encoding="utf-8"
    )
    assert main(["scan", str(root)]) == 0
    assert main(["scan", str(root), "--fail-on", "high"]) == 1


def test_bad_config_exits_2_with_message(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".kavach.json").write_text('{"nope": 1}', encoding="utf-8")
    assert main(["scan", str(tmp_path)]) == 2
    assert "nope" in capsys.readouterr().err


def test_weakening_notice_is_printed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    put(tmp_path, "app/a.py")
    (tmp_path / ".kavach.json").write_text(
        '{"exclude": ["x/"], "fail_on": "critical", "engines": ["injection"]}', encoding="utf-8"
    )
    main(["scan", str(tmp_path)])
    out = capsys.readouterr().out
    assert out.count("note:") == 3 and "path prefix" in out and "critical" in out
    main(["scan", str(tmp_path), "--config", str(tmp_path / "none.json")])  # missing explicit file
    clean = tmp_path / "clean"
    clean.mkdir()
    capsys.readouterr()
    main(["scan", str(clean)])
    assert "note:" not in capsys.readouterr().out


def test_summary_has_counts_gate_and_hidden_by_triage(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    put(tmp_path, "app/a.py")
    put(tmp_path, "tests/test_a.py")
    main(["scan", str(tmp_path), "--engines", "injection"])
    out = capsys.readouterr().out
    assert out.startswith("kavach: FAILED") and "hidden by triage" in out and "high" in out
    main(["scan", str(tmp_path), "--engines", "injection", "--no-triage"])
    assert "hidden by triage" not in capsys.readouterr().out


def test_quiet_prints_the_verdict_line_and_notices_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    put(tmp_path, "app/a.py")
    main(["scan", str(tmp_path), "--engines", "injection", "--quiet"])
    lines = capsys.readouterr().out.strip().splitlines()
    assert lines[0].startswith("kavach: ")
    assert all(ln.startswith("note: ") for ln in lines[1:])  # --engines weakens the gate


def test_advisory_data_dir_scans_dependencies(tmp_path: Path) -> None:
    from bench.datasets import DEPENDENCY_USE_CASES, seed_dependency_use_repo

    from app.advisory.store import AdvisoryStore

    repo = tmp_path / "repo"
    seed_dependency_use_repo(repo)
    advs = [
        advisory(f"GHSA-{i:04d}", pkg(e, n, "0", "999.0.0"))
        for i, (e, n, _v, _s) in enumerate(DEPENDENCY_USE_CASES)
    ]
    snap, public = make_snapshot(tmp_path / "snap", advs)
    keys = trust(tmp_path / "data" / "advisory" / "trusted_keys.txt", public)
    AdvisoryStore(tmp_path / "data").install(zip_dir(snap, tmp_path / "snap.zip"), keys)
    out, none = tmp_path / "with.json", tmp_path / "without.json"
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
    assert any(
        f["engine"] == "dependencies"
        for f in json.loads(out.read_text(encoding="utf-8"))["findings"]
    )
    main(
        [
            "scan",
            str(repo),
            "--engines",
            "dependencies",
            "--json",
            str(none),
            "--markdown",
            str(tmp_path / "m.md"),
        ]
    )
    assert not json.loads(none.read_text(encoding="utf-8"))["findings"]
    assert "--advisory-data-dir" in (tmp_path / "m.md").read_text(encoding="utf-8")


def test_missing_snapshot_dir_exits_2(tmp_path: Path) -> None:
    put(tmp_path, "app/a.py")
    assert main(["scan", str(tmp_path), "--advisory-data-dir", str(tmp_path / "nope")]) == 2


@pytest.mark.skipif(not HAVE_GIT, reason="git is not installed")
def test_staged_limits_findings_to_staged_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    git(tmp_path, "init", "-q", "-b", "main")
    put(tmp_path, "app/a.py")
    put(tmp_path, "app/b.py")
    git(tmp_path, "add", "app/a.py")
    out = tmp_path / "o.json"
    main(["scan", str(tmp_path), "--engines", "injection", "--staged", "--json", str(out)])
    paths = {f["path"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert paths == {"app/a.py"} and "limited to 1 changed file" in capsys.readouterr().out


@pytest.mark.skipif(not HAVE_GIT, reason="git is not installed")
@pytest.mark.parametrize("flag", [["--staged"], ["--changed-since", "main"]])
def test_write_baseline_with_a_filtered_run_is_refused(
    tmp_path: Path, flag: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    git(tmp_path, "init", "-q", "-b", "main")
    put(tmp_path, "app/a.py")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-q", "-m", "x")
    target = tmp_path / "base.json"
    assert main(["scan", str(tmp_path), *flag, "--write-baseline", str(target)]) == 2
    assert not target.exists() and "--write-baseline" in capsys.readouterr().err


def test_staged_without_a_git_repository_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    assert main(["scan", str(tmp_path), "--staged"]) == 2


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.startswith(f"kavach {__version__} (rule catalog ")


def test_no_network(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    put(tmp_path, "app/a.py")

    def deny(*_a: Any, **_k: Any) -> None:
        raise AssertionError("network used")

    monkeypatch.setattr(socket.socket, "connect", deny)
    assert main(["scan", str(tmp_path), "--engines", "injection"]) == 1


def test_console_script_is_declared() -> None:
    meta = tomllib.loads(
        (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    )
    assert meta["project"]["scripts"]["kavach"] == "app.kavach_cli:main"
