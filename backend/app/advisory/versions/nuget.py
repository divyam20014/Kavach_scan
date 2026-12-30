"""NuGet ordering: SemVer 2 with up to four numeric parts and case-insensitive labels."""

from __future__ import annotations

import re
from typing import Any

_NUGET = re.compile(r"^(\d+(?:\.\d+){0,3})(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$")


def parse(version: str) -> tuple[Any, ...]:
    m = _NUGET.match(version.strip())
    if not m:
        raise ValueError(f"not a NuGet version: {version!r}")
    core, pre, build = m.groups()
    if (pre is not None and "" in pre.split(".")) or (build is not None and "" in build.split(".")):
        raise ValueError(f"empty identifier in version: {version!r}")
    parts = [int(p) for p in core.split(".")]
    parts += [0] * (4 - len(parts))
    if pre is None:
        return (*parts, (1,))
    ids = tuple((0, int(i), "") if i.isdigit() else (1, 0, i.lower()) for i in pre.split("."))
    return (*parts, (0, ids))


def compare(a: str, b: str) -> int:
    ka, kb = parse(a), parse(b)
    return (ka > kb) - (ka < kb)
