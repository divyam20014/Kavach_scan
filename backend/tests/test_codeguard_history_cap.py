"""History analysis must say when older commits were left out (it used to finish silently)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from app.codeguard import gitlog
from app.codeguard.runner import CodeGuardRunner
from app.scanners.repo_scan.availability import find_tool
from tests.test_codeguard_job import AWS, make_project_for, run_job


def _log(n: int) -> str:
    return "".join(
        f"@@@CG-COMMIT {i:040d}\x1fBench\x1f2024-01-01T00:00:00+00:00\x1fc{i}\n"
        f"diff --git a/f.py b/f.py\n--- a/f.py\n+++ b/f.py\n@@ -0,0 +1 @@\n+x = {i}\n"
        for i in range(n)
    )


def test_analyze_reports_truncation_when_more_commits_than_the_cap_are_supplied() -> None:
    res = gitlog.analyze(_log(4), max_commits=3)
    assert res.truncated and res.commits_scanned == 3
    assert any("only the 3 most recent commits were analysed" in w for w in res.warnings)


def test_analyze_is_silent_when_the_history_fits_the_cap() -> None:
    res = gitlog.analyze(_log(3), max_commits=3)
    assert not res.truncated and res.commits_scanned == 3 and res.warnings == []


@pytest.mark.skipif(not find_tool("", ["git"]), reason="git not installed")
def test_job_warns_and_misses_a_credential_older_than_the_history_cap(repo, settings, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    git = find_tool("", ["git"])
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.invalid", "PATH": os.environ.get("PATH", ""),
           "SystemRoot": os.environ.get("SystemRoot", "")}

    def g(*a: str) -> None:
        subprocess.run([git, "-c", "commit.gpgsign=false", *a], cwd=tmp_path, env=env, check=True, capture_output=True)

    g("init", "-q")
    (tmp_path / "conf.py").write_text(f'KEY = "{AWS}"\n', encoding="utf-8")
    g("add", ".")
    g("commit", "-q", "-m", "oldest: add credential")
    (tmp_path / "conf.py").write_text('import os\nKEY = os.environ["KEY"]\n', encoding="utf-8")
    g("commit", "-qam", "use env")
    for i in range(3):
        (tmp_path / f"n{i}.py").write_text(f"x = {i}\n", encoding="utf-8")
        g("add", ".")
        g("commit", "-q", "-m", f"later {i}")
    project = make_project_for(repo, tmp_path)

    capped = run_job(repo, settings, project, {"engines": ["git_history"], "git_history_max_commits": 3},
                     runner=CodeGuardRunner(git_availability=lambda: git))
    findings = repo.list_findings(project.project_id, limit=20).items
    assert not [f for f in findings if f.rule_id == "CG-GIT-001"]  # the credential is older than the 3 newest commits
    assert any("only the 3 most recent commits were analysed" in w for w in capped.warnings), capped.warnings
