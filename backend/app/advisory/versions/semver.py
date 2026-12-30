"""SemVer 2.0 precedence, also used for Go (`v` prefix), Cargo and npm-style short versions."""

from __future__ import annotations

import re
from typing import Any

_SEMVER = re.compile(
    r"^[vV]?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$"
)


def parse(version: str) -> tuple[Any, ...]:
    """A sort key. Raises `ValueError` for anything that is not a SemVer-style version."""
    m = _SEMVER.match(version.strip())
    if not m:
        raise ValueError(f"not a semantic version: {version!r}")
    major, minor, patch, pre, build = m.groups()
    if pre is not None and any(not ident for ident in pre.split(".")):
        raise ValueError(f"empty pre-release identifier: {version!r}")
    if build is not None and any(not ident for ident in build.split(".")):
        raise ValueError(f"empty build identifier: {version!r}")
    core = (int(major), int(minor or 0), int(patch or 0))
    if pre is None:
        return (*core, (1,))  # a release is above every pre-release of the same core
    ids = tuple((0, int(i), "") if i.isdigit() else (1, 0, i) for i in pre.split("."))
    return (*core, (0, ids))


def compare(a: str, b: str) -> int:
    ka, kb = parse(a), parse(b)
    return (ka > kb) - (ka < kb)
