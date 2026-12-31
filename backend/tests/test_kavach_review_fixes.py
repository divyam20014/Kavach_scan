"""Review findings for Phase 7, one test each."""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from app.codeguard import ci
from app.kavach import changed, config, doctor
from app.kavach_cli import main
from tests.advisory_helpers import advisory, make_snapshot, pkg, trust, zip_dir

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import build_offline_bundle as bundle  # noqa: E402

from tests.test_kavach_bundle import make_wheel  # noqa: E402

BUG = """
    import os
    from flask import request
    def a():
        os.system("ls " + request.args["x"])
"""
ENGINES = ("injection", "authentication", "authorization", "api_security", "secrets")


def put(root: Path, rel: str, text: str = BUG) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(text), encoding="utf-8")


def git(root: Path, *args: str, env: dict[str, str] | None = None) -> None:
    subprocess.run(  # noqa: S603
        ["git", "-c", "user.email=t@t", "-c", "user.name=t", *args],  # noqa: S607
        cwd=root,
        check=True,
        capture_output=True,
        env={**os.environ, **(env or {})},
    )


# C1: a commit -a / hook run reads the index git hands it through GIT_INDEX_FILE ------------
def test_staged_reads_the_index_named_by_git_index_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    git(tmp_path, "init", "-q", "-b", "main")
    put(tmp_path, "keep.py", "x = 1\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-q", "-m", "base")
    alt = tmp_path / "alt-index"
    git(tmp_path, "read-tree", "HEAD", env={"GIT_INDEX_FILE": str(alt)})
    put(tmp_path, "new.py", "x = 2\n")
    git(tmp_path, "add", "new.py", env={"GIT_INDEX_FILE": str(alt)})
    assert changed.staged(tmp_path) == frozenset()  # the default index has nothing staged
    monkeypatch.setenv("GIT_INDEX_FILE", str(alt))
    assert changed.staged(tmp_path) == frozenset({"new.py"})


# C2: the bundle check must not be satisfied by the build machine's own packages -----------
def test_the_bundle_check_ignores_packages_installed_on_the_build_machine(tmp_path: Path) -> None:
    probe = subprocess.run(
        [sys.executable, "-m", "pip", "--version"], capture_output=True, check=False
    )  # noqa: S603
    if probe.returncode != 0:
        pytest.skip("pip is not available")
    wheel = make_wheel(tmp_path / "dist", "app", "Requires-Dist: pip\n")  # pip is installed here
    house = tmp_path / "house"
    house.mkdir()
    with pytest.raises(bundle.BundleError, match="pip"):
        bundle.build(wheel, house, tmp_path / "b.zip")


def test_pip_environment_variables_cannot_satisfy_the_bundle_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    probe = subprocess.run(
        [sys.executable, "-m", "pip", "--version"], capture_output=True, check=False
    )  # noqa: S603
    if probe.returncode != 0:
        pytest.skip("pip is not available")
    elsewhere = tmp_path / "elsewhere"
    make_wheel(elsewhere, "dep9")
    monkeypatch.setenv("PIP_FIND_LINKS", str(elsewhere))
    wheel = make_wheel(tmp_path / "dist", "app", "Requires-Dist: dep9\n")
    house = tmp_path / "house"
    house.mkdir()
    with pytest.raises(bundle.BundleError, match="dep9"):
        bundle.build(wheel, house, tmp_path / "b.zip")


# I1: a filtered run with a baseline ----------------------------------------------------------
def test_a_filtered_run_does_not_call_untouched_findings_fixed(tmp_path: Path) -> None:
    put(tmp_path, "app/a.py")
    put(tmp_path, "app/b.py")
    full = ci.run(tmp_path, engines=("injection",), context={})
    base = tmp_path / "base.json"
    import json

    base.write_text(json.dumps(full.baseline_doc), encoding="utf-8")
    res = ci.run(
        tmp_path,
        engines=("injection",),
        context={},
        baseline=base,
        only_paths=frozenset({"app/a.py"}),
    )
    assert res.comparison is not None and res.comparison["fixed"] == []
    assert res.exit_code == 0


def test_a_filtered_run_ignores_routes_in_unchanged_files(tmp_path: Path) -> None:
    put(tmp_path, "a.py", "x = 1\n")
    first = ci.run(tmp_path, engines=ENGINES, context={})
    import json

    base = tmp_path / "base.json"
    base.write_text(json.dumps(first.baseline_doc), encoding="utf-8")
    put(
        tmp_path,
        "b.py",
        'from fastapi import FastAPI\napp = FastAPI()\n@app.get("/open")\ndef open_route():\n    return 1\n',
    )
    unfiltered = ci.run(tmp_path, engines=ENGINES, context={}, baseline=base)
    filtered = ci.run(
        tmp_path, engines=ENGINES, context={}, baseline=base, only_paths=frozenset({"a.py"})
    )
    assert unfiltered.exit_code == 1, "the new unauthenticated route must fail the unfiltered gate"
    assert filtered.exit_code == 0


# I2: command-line paths are taken as given (relative to the working directory) ---------------
def test_relative_command_line_paths_resolve_against_the_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, cwd = tmp_path / "repo", tmp_path / "cwd"
    put(root, "app/a.py")
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    assert (
        main(
            [
                "scan",
                str(root),
                "--engines",
                "injection",
                "--write-baseline",
                "wb.json",
                "--json",
                "out.json",
            ]
        )
        == 1
    )
    assert (cwd / "wb.json").is_file() and (cwd / "out.json").is_file()
    assert not (root / "wb.json").exists() and not (root / "out.json").exists()
    assert main(["scan", str(root), "--engines", "injection", "--baseline", "wb.json"]) == 0


# I3: silent weakening --------------------------------------------------------------------------
def test_a_raised_min_confidence_is_noticed() -> None:
    assert config.weakening({"min_confidence": "confirmed"})
    assert config.weakening({"min_confidence": "probable"})
    assert config.weakening({"min_confidence": "potential"}) == []
    assert config.weakening({"min_confidence": "needs_review"}) == []


def test_quiet_still_prints_the_notices(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    put(tmp_path, "app/a.py")
    (tmp_path / ".kavach.json").write_text(
        '{"fail_on": "critical", "min_confidence": "confirmed"}', encoding="utf-8"
    )
    main(["scan", str(tmp_path), "--engines", "injection", "--quiet"])
    out = capsys.readouterr().out
    assert out.startswith("kavach: PASSED") and out.count("note:") == 2


# I4: a corrupt snapshot must not pass ----------------------------------------------------------
def _snapshot(tmp_path: Path) -> Path:
    from app.advisory.store import AdvisoryStore

    snap, public = make_snapshot(
        tmp_path / "snap", [advisory("GHSA-0001", pkg("PyPI", "x", "0", "9"))]
    )
    keys = trust(tmp_path / "data" / "advisory" / "trusted_keys.txt", public)
    AdvisoryStore(tmp_path / "data").install(zip_dir(snap, tmp_path / "snap.zip"), keys)
    shard = next((tmp_path / "data" / "advisory" / "active" / "shards").rglob("*.jsonl"))
    shard.write_bytes(b"not the signed content\n")
    return tmp_path / "data"


def test_doctor_fails_on_a_corrupt_snapshot(tmp_path: Path) -> None:
    data = _snapshot(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    code, lines = doctor.run(repo, data)
    assert code == 1 and any("problem: snapshot" in ln for ln in lines)


def test_scan_refuses_a_corrupt_snapshot(tmp_path: Path) -> None:
    data = _snapshot(tmp_path)
    repo = tmp_path / "repo"
    put(repo, "requirements.txt", "x==1\n")
    assert (
        main(["scan", str(repo), "--engines", "dependencies", "--advisory-data-dir", str(data)])
        == 2
    )


# I5: git must not be found in the current directory on Windows -------------------------------
@pytest.mark.skipif(
    sys.platform != "win32", reason="the current directory is searched first only on Windows"
)
def test_a_planted_git_in_the_working_directory_is_not_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    trap = tmp_path / "trap"
    trap.mkdir()
    (trap / "git.bat").write_text("@echo planted> planted.txt\r\n", encoding="utf-8")
    (trap / "git.cmd").write_text("@echo planted> planted.txt\r\n", encoding="utf-8")
    monkeypatch.chdir(trap)
    changed.staged(repo)
    assert not (trap / "planted.txt").exists()
