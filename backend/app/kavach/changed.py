"""Files changed in a git checkout, for hook runs (`kavach scan --staged` / `--changed-since REF`).

Only local git is used, through the sanctioned process adapter, with prompts and hooks off.
Paths come back POSIX style and relative to the scan root; deleted files are left out."""

from __future__ import annotations

import os
import re
from pathlib import Path

from app.integrations.process import ProcessPolicyError, find_executable, run_process

REF = re.compile(r"^[A-Za-z0-9._/~^@{}][A-Za-z0-9._/~^@{}-]{0,199}$")
TIMEOUT = 30


class GitError(Exception):
    """git is missing, the path is not a repository, or the reference is unusable."""


def _find_git() -> str | None:
    """Find git on PATH only: on Windows the current directory is searched first otherwise."""
    old = os.environ.get("NoDefaultCurrentDirectoryInExePath")
    os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"
    try:
        return find_executable(["git"])
    finally:
        if old is None:
            os.environ.pop("NoDefaultCurrentDirectoryInExePath", None)
        else:
            os.environ["NoDefaultCurrentDirectoryInExePath"] = old


def _git(root: Path, *args: str) -> str:
    exe = _find_git()
    if exe is None:
        raise GitError("git is not installed (needed for --staged and --changed-since)")
    env = {"GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"}
    for name in ("GIT_CEILING_DIRECTORIES", "GIT_INDEX_FILE"):  # git sets the index for `commit -a`
        if os.environ.get(name):
            env[name] = os.environ[name]
    argv = [exe, "-c", "core.hooksPath=/nonexistent-hooks", "-c", "core.fsmonitor=false", *args]
    try:
        done = run_process(
            argv, allowed_executables=[exe], cwd=root, timeout=TIMEOUT, extra_env=env
        )
    except (OSError, ProcessPolicyError) as exc:
        raise GitError(f"git failed to run ({exc.__class__.__name__})") from exc
    if not done.ok:
        first = done.stderr.decode("utf-8", "replace").strip().splitlines()[:1]
        raise GitError(first[0] if first else "git failed")
    return done.stdout.decode("utf-8", "replace")


def _names(out: str, root: Path) -> frozenset[str]:
    names = (n for n in out.split("\0") if n)
    return frozenset(n for n in names if (root / n).is_file())


def staged(root: Path) -> frozenset[str]:
    out = _git(root, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "--relative", "-z")
    return _names(out, root)


def since(root: Path, ref: str) -> frozenset[str]:
    """Changes since the merge base with `ref`, plus staged, unstaged and untracked files."""
    if not REF.match(ref):
        raise GitError(f"not a usable git reference: {ref[:40]!r}")
    base = _git(root, "merge-base", ref, "HEAD").strip()
    tracked = _git(root, "diff", "--name-only", "--diff-filter=ACMR", "--relative", "-z", base)
    fresh = _git(root, "ls-files", "--others", "--exclude-standard", "-z")
    return _names(tracked, root) | _names(fresh, root)
