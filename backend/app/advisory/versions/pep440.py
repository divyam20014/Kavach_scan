"""PEP 440 ordering: epochs, dev < a < b < rc < final < post, and local versions."""

from __future__ import annotations

import re
from typing import Any

_PEP440 = re.compile(
    r"""^\s*v?
    (?:(?P<epoch>[0-9]+)!)?
    (?P<release>[0-9]+(?:\.[0-9]+)*)
    (?P<pre>[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>[0-9]+)?)?
    (?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?))?
    (?P<dev>[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>[0-9]+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    \s*$""",
    re.VERBOSE | re.IGNORECASE,
)
_PRE_RANK = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}


def parse(version: str) -> tuple[Any, ...]:
    """A sort key. Raises `ValueError` for anything that is not a PEP 440 version."""
    m = _PEP440.match(version)
    if not m:
        raise ValueError(f"not a PEP 440 version: {version!r}")
    release = [int(p) for p in m.group("release").split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    pre = (
        (1, _PRE_RANK[m.group("pre_l").lower()], int(m.group("pre_n") or 0))
        if m.group("pre")
        else None
    )
    post = None
    if m.group("post"):
        post = (1, int(m.group("post_n1") or m.group("post_n2") or 0))
    dev = (0, int(m.group("dev_n") or 0)) if m.group("dev") else (1, 0)
    if pre is None and post is None and m.group("dev"):
        pre_key: tuple[int, ...] = (0,)  # a bare dev release sorts below every pre-release
    elif pre is None:
        pre_key = (2,)
    else:
        pre_key = pre
    local: tuple[Any, ...] = (0,)
    if m.group("local"):
        parts = re.split(r"[-_.]", m.group("local").lower())
        local = (1, tuple((1, int(p), "") if p.isdigit() else (0, 0, p) for p in parts))
    return (int(m.group("epoch") or 0), tuple(release), pre_key, post or (0,), dev, local)


def compare(a: str, b: str) -> int:
    ka, kb = parse(a), parse(b)
    return (ka > kb) - (ka < kb)
