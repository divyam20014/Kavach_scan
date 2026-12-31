"""Changed-file discovery for hooks: staged files and files changed since a ref."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from app.kavach import changed

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def git(root: Path, *args: str) -> None:
    subprocess.run(  # noqa: S603
        ["git", "-c", "user.email=t@t", "-c", "user.name=t", *args],  # noqa: S607
        cwd=root,
        check=True,
        capture_output=True,
    )


def put(root: Path, rel: str, text: str = "x = 1\n") -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    git(tmp_path, "init", "-q", "-b", "main")
    put(tmp_path, "keep.py")
    put(tmp_path, "gone.py")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-q", "-m", "base")
    return tmp_path


def test_staged_lists_added_and_modified_not_deleted(repo: Path) -> None:
    put(repo, "keep.py", "x = 2\n")
    put(repo, "new/a.py")
    (repo / "gone.py").unlink()
    git(repo, "add", "-A")
    assert changed.staged(repo) == frozenset({"keep.py", "new/a.py"})


def test_staged_ignores_unstaged_changes(repo: Path) -> None:
    put(repo, "keep.py", "x = 3\n")
    assert changed.staged(repo) == frozenset()


def test_since_includes_committed_unstaged_and_untracked(repo: Path) -> None:
    git(repo, "branch", "base")
    put(repo, "c.py")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "c")
    put(repo, "keep.py", "x = 9\n")  # unstaged change
    put(repo, "u.py")  # untracked
    assert changed.since(repo, "base") == frozenset({"c.py", "keep.py", "u.py"})


def test_gitignored_files_are_left_out(repo: Path) -> None:
    git(repo, "branch", "base")
    put(repo, ".gitignore", "ignored/\n")
    put(repo, "ignored/a.py")
    got = changed.since(repo, "base")
    assert "ignored/a.py" not in got and ".gitignore" in got


def test_not_a_repository_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    with pytest.raises(changed.GitError):
        changed.staged(tmp_path)


@pytest.mark.parametrize("ref", ["--output=x", "a b", "", "-x", "a" * 201])
def test_bad_ref_raises(repo: Path, ref: str) -> None:
    with pytest.raises(changed.GitError):
        changed.since(repo, ref)


def test_missing_git_raises(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda *_a, **_k: None)
    with pytest.raises(changed.GitError, match="git"):
        changed.staged(repo)
