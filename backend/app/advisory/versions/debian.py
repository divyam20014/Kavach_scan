"""Debian `dpkg --compare-versions` ordering: `[epoch:]upstream[-revision]`, `~` sorts first."""

from __future__ import annotations

import re

_UPSTREAM = re.compile(r"^[0-9][A-Za-z0-9.+~-]*$")
_REVISION = re.compile(r"^[A-Za-z0-9.+~]+$")


def parse(version: str) -> tuple[int, str, str]:
    s = version.strip()
    epoch = 0
    if ":" in s:
        epoch_text, s = s.split(":", 1)
        if not epoch_text.isascii() or not epoch_text.isdigit():
            raise ValueError(f"bad Debian epoch in {version!r}")
        epoch = int(epoch_text)
    upstream, revision = s.rsplit("-", 1) if "-" in s else (s, "")
    if not _UPSTREAM.match(upstream) or (("-" in s) and not _REVISION.match(revision)):
        raise ValueError(f"not a Debian version: {version!r}")
    return epoch, upstream, revision


def _order(c: str) -> int:
    if not c:
        return 0
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    if c == "~":
        return -1
    return ord(c) + 256


def _verrevcmp(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _order(a[i]) if i < len(a) else 0
            bc = _order(b[j]) if j < len(b) else 0
            if ac != bc:
                return ac - bc
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def compare(a: str, b: str) -> int:
    ea, ua, ra = parse(a)
    eb, ub, rb = parse(b)
    if ea != eb:
        return -1 if ea < eb else 1
    for x, y in ((ua, ub), (ra, rb)):
        result = _verrevcmp(x, y)
        if result:
            return -1 if result < 0 else 1
    return 0
