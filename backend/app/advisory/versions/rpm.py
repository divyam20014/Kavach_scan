"""RPM `rpmvercmp` ordering on `[epoch:]version[-release]`, including `~` and `^`."""

from __future__ import annotations

import re

_EVR = re.compile(r"^(?:(\d+):)?([A-Za-z0-9._+~^]+)(?:-([A-Za-z0-9._+~^]+))?$")


def parse(evr: str) -> tuple[int, str, str]:
    m = _EVR.match(evr.strip())
    if not m:
        raise ValueError(f"not an RPM version: {evr!r}")
    epoch, version, release = m.groups()
    return int(epoch or 0), version, release or ""


def _digit(c: str) -> bool:
    return c in "0123456789" and c != ""


def _alpha(c: str) -> bool:
    return c != "" and c.isascii() and c.isalpha()


def _vercmp(a: str, b: str) -> int:
    if a == b:
        return 0
    i = j = 0
    na, nb = len(a), len(b)
    while i < na or j < nb:
        while i < na and not (_digit(a[i]) or _alpha(a[i])) and a[i] not in "~^":
            i += 1
        while j < nb and not (_digit(b[j]) or _alpha(b[j])) and b[j] not in "~^":
            j += 1
        ca = a[i] if i < na else ""
        cb = b[j] if j < nb else ""
        if ca == "~" or cb == "~":
            if ca != "~":
                return 1
            if cb != "~":
                return -1
            i += 1
            j += 1
            continue
        if ca == "^" or cb == "^":
            if not ca:
                return -1
            if not cb:
                return 1
            if ca != "^":
                return 1
            if cb != "^":
                return -1
            i += 1
            j += 1
            continue
        if not (ca and cb):
            break
        numeric = _digit(ca)
        test = _digit if numeric else _alpha
        si, sj = i, j
        while i < na and test(a[i]):
            i += 1
        while j < nb and test(b[j]):
            j += 1
        seg1, seg2 = a[si:i], b[sj:j]
        if not seg1:
            return -1
        if not seg2:
            return 1 if numeric else -1
        if numeric:
            seg1, seg2 = seg1.lstrip("0"), seg2.lstrip("0")
            if len(seg1) != len(seg2):
                return 1 if len(seg1) > len(seg2) else -1
        if seg1 != seg2:
            return 1 if seg1 > seg2 else -1
    if i >= na and j >= nb:
        return 0
    return 1 if i < na else -1


def compare(a: str, b: str) -> int:
    ea, va, ra = parse(a)
    eb, vb, rb = parse(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _vercmp(va, vb) or _vercmp(ra, rb)
