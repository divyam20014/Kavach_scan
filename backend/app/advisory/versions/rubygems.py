"""RubyGems `Gem::Version` ordering: a letter segment makes a pre-release that sorts below."""

from __future__ import annotations

import re

_VALID = re.compile(r"^\s*[0-9]+(?:\.[0-9a-zA-Z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\s*$")
_SEGMENTS = re.compile(r"[0-9]+|[a-z]+", re.IGNORECASE)


def _canonical(version: str) -> list[int | str]:
    if not _VALID.match(version):
        raise ValueError(f"not a RubyGems version: {version!r}")
    segments: list[int | str] = [
        int(s) if s.isdigit() else s
        for s in _SEGMENTS.findall(version.strip().replace("-", ".pre."))
    ]
    first_str = next((i for i, s in enumerate(segments) if isinstance(s, str)), len(segments))

    def strip_zeros(part: list[int | str]) -> list[int | str]:
        while part and part[-1] == 0:
            part = part[:-1]
        return part

    return strip_zeros(segments[:first_str]) + strip_zeros(segments[first_str:])


def compare(a: str, b: str) -> int:
    left, right = _canonical(a), _canonical(b)
    for i in range(max(len(left), len(right)) + 1):
        x = left[i] if i < len(left) else 0
        y = right[i] if i < len(right) else 0
        if x == y:
            continue
        if isinstance(x, str) and isinstance(y, int):
            return -1
        if isinstance(x, int) and isinstance(y, str):
            return 1
        return -1 if x < y else 1  # type: ignore[operator]
    return 0
