"""Version comparison per package ecosystem and the OSV affected-range walk.

A version, bound or ecosystem we cannot parse is *unknown* (`None`), never a guess.
"""

from __future__ import annotations

import functools
from collections.abc import Callable, Sequence

from app.advisory.model import AffectedRange, Event
from app.advisory.versions import debian, maven, nuget, pep440, rpm, rubygems, semver


class VersionError(ValueError):
    """A version string is invalid for its ecosystem, or the ecosystem is unsupported."""


COMPARATORS: dict[str, Callable[[str, str], int]] = {
    "npm": semver.compare,
    "crates.io": semver.compare,
    "go": semver.compare,
    "hex": semver.compare,
    "pub": semver.compare,
    "pypi": pep440.compare,
    "maven": maven.compare,
    "rubygems": rubygems.compare,
    "nuget": nuget.compare,
    "debian": debian.compare,
    "ubuntu": debian.compare,
    "red hat": rpm.compare,
    "rocky linux": rpm.compare,
    "almalinux": rpm.compare,
    "suse": rpm.compare,
    "opensuse": rpm.compare,
}


def _comparator(ecosystem: str) -> Callable[[str, str], int]:
    # OSV names distro ecosystems with a release suffix ("Debian:12", "Alpine:v3.18")
    key = ecosystem.split(":", 1)[0].strip().lower()
    try:
        return COMPARATORS[key]
    except KeyError:
        raise VersionError(f"unsupported ecosystem: {ecosystem!r}") from None


def compare(ecosystem: str, a: str, b: str) -> int:
    """-1, 0 or 1. Raises `VersionError` for an invalid version or an unsupported ecosystem."""
    fn = _comparator(ecosystem)
    try:
        return fn(a, b)
    except ValueError as exc:
        raise VersionError(str(exc)) from exc


# At the same version a bound closes before an `introduced` reopens, so contiguous intervals
# ([0, fixed 2.0] then [introduced 2.0, ...]) stay affected.
_KIND_ORDER = {"fixed": 0, "last_affected": 0, "introduced": 1, "limit": 2}


def _in_range(cmp: Callable[[str, str], int], version: str, rng: AffectedRange) -> bool:
    """OSV semantics: walk the events in version order; `0` is the lowest possible version."""

    def at_or_above(value: str) -> bool:
        return value == "0" or cmp(version, value) >= 0

    def by_version(x: Event, y: Event) -> int:
        if x.value == "0" or y.value == "0":
            if x.value == y.value:
                return _KIND_ORDER[x.kind] - _KIND_ORDER[y.kind]
            return -1 if x.value == "0" else 1
        return cmp(x.value, y.value) or _KIND_ORDER[x.kind] - _KIND_ORDER[y.kind]

    affected = False
    for ev in sorted(rng.events, key=functools.cmp_to_key(by_version)):
        if ev.kind == "introduced":
            affected = affected or at_or_above(ev.value)
        elif ev.kind == "fixed":
            if at_or_above(ev.value):
                affected = False
        elif ev.kind == "last_affected":
            if cmp(version, ev.value) > 0:
                affected = False
        elif ev.kind == "limit" and ev.value != "*" and at_or_above(ev.value):
            return False
    return affected


def is_affected(
    ecosystem: str,
    version: str,
    ranges: Sequence[AffectedRange],
    versions: Sequence[str] = (),
) -> bool | None:
    """True/False, or None when the version, a bound or the ecosystem cannot be compared."""
    if version in versions:  # an exact listing is a string match, no parsing needed
        return True
    try:
        cmp = _comparator(ecosystem)
        cmp(version, version)  # validates the version itself
    except (VersionError, ValueError):
        return None
    for listed in versions:
        try:
            if cmp(version, listed) == 0:
                return True
        except ValueError:
            continue
    unknown = False
    for rng in ranges:
        if not rng.events:
            unknown = True  # nothing to evaluate
            continue
        try:
            if _in_range(cmp, version, rng):
                return True
        except ValueError:
            unknown = True
    return None if unknown else False
