"""Version comparison for the semver family and PEP 440, and the affected-range walk."""

from __future__ import annotations

import itertools
import json
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from app.advisory.model import AffectedRange, Event
from app.advisory.versions import VersionError, compare, is_affected

VEC = Path(__file__).parent / "advisory_vectors"


def _load(name: str) -> dict[str, list]:  # type: ignore[type-arg]
    return json.loads((VEC / name).read_text(encoding="utf-8"))


def _pairs(name: str) -> list[tuple[str, str, int]]:
    data = _load(name)
    out: list[tuple[str, str, int]] = []
    for (i, a), (j, b) in itertools.combinations(enumerate(data["ordered"]), 2):
        assert i < j
        out += [(a, b, -1), (b, a, 1)]
    out += [(a, b, 0) for a, b in data["equal"]] + [(b, a, 0) for a, b in data["equal"]]
    return out


@pytest.mark.parametrize(("a", "b", "expected"), _pairs("semver.json"))
def test_semver_vectors(a: str, b: str, expected: int) -> None:
    assert compare("npm", a, b) == expected


@pytest.mark.parametrize(("a", "b", "expected"), _pairs("pep440.json"))
def test_pep440_vectors(a: str, b: str, expected: int) -> None:
    assert compare("PyPI", a, b) == expected


@pytest.mark.parametrize(("eco", "file"), [("npm", "semver.json"), ("PyPI", "pep440.json")])
def test_invalid_versions_raise(eco: str, file: str) -> None:
    for bad in _load(file)["invalid"]:
        with pytest.raises(VersionError):
            compare(eco, bad, "1.0.0")
        with pytest.raises(VersionError):
            compare(eco, "1.0.0", bad)


def test_unsupported_ecosystem_raises() -> None:
    with pytest.raises(VersionError):
        compare("Nonexistent", "1", "2")


@pytest.mark.parametrize("eco", ["npm", "crates.io", "Go", "Packagist", "Hex", "Pub"])
def test_semver_family_is_routed_to_semver(eco: str) -> None:
    assert compare(eco, "1.0.0-rc.1", "1.0.0") == -1


def _r(*events: tuple[str, str], type_: str = "SEMVER") -> AffectedRange:
    return AffectedRange(type_, tuple(Event(k, v) for k, v in events))  # type: ignore[arg-type]


def test_is_affected_fixed_is_exclusive_last_affected_inclusive() -> None:
    fixed = [_r(("introduced", "1.0.0"), ("fixed", "1.2.0"))]
    last = [_r(("introduced", "1.0.0"), ("last_affected", "1.2.0"))]
    assert is_affected("npm", "1.1.9", fixed) is True
    assert is_affected("npm", "1.2.0", fixed) is False
    assert is_affected("npm", "0.9.9", fixed) is False
    assert is_affected("npm", "1.2.0", last) is True
    assert is_affected("npm", "1.2.1", last) is False


def test_is_affected_introduced_zero_and_no_fix_means_always_affected() -> None:
    rng = [_r(("introduced", "0"))]
    assert is_affected("npm", "0.0.1", rng) is True
    assert is_affected("npm", "99.0.0", rng) is True


def test_is_affected_prerelease_does_not_match_range_ending_at_release() -> None:
    rng = [_r(("introduced", "0"), ("fixed", "1.0.0"))]
    assert is_affected("npm", "1.0.0-rc.1", rng) is True  # below the fix
    assert is_affected("npm", "1.0.0", rng) is False
    later = [_r(("introduced", "1.0.0"), ("fixed", "2.0.0"))]
    assert is_affected("npm", "1.0.0-rc.1", later) is False  # before the introduced release


def test_is_affected_multiple_intervals_and_limit() -> None:
    rng = [
        _r(("introduced", "1.0.0"), ("fixed", "1.5.0"), ("introduced", "2.0.0"), ("fixed", "2.3.0"))
    ]
    assert [is_affected("npm", v, rng) for v in ("1.4.0", "1.9.0", "2.1.0", "2.3.0")] == [
        True,
        False,
        True,
        False,
    ]
    capped = [_r(("introduced", "1.0.0"), ("limit", "3.0.0"))]
    assert is_affected("npm", "2.9.9", capped) is True
    assert is_affected("npm", "3.0.0", capped) is False


def test_is_affected_event_order_in_the_file_does_not_matter() -> None:
    rng = [_r(("fixed", "1.2.0"), ("introduced", "1.0.0"))]
    assert is_affected("npm", "1.1.0", rng) is True
    assert is_affected("npm", "1.2.0", rng) is False


def test_is_affected_unparseable_is_none() -> None:
    rng = [_r(("introduced", "0"), ("fixed", "1.0.0"))]
    assert is_affected("npm", "garbage", rng) is None
    assert (
        is_affected("npm", "0.5.0", [_r(("introduced", "0"), ("fixed", "not-a-version"))]) is None
    )
    assert is_affected("Nonexistent", "1", rng) is None


def test_explicit_versions_list_matches_exactly() -> None:
    assert is_affected("PyPI", "3.2.1", [], ("3.2", "3.2.1")) is True
    assert is_affected("PyPI", "3.2.1.0", [], ("3.2", "3.2.1")) is True  # equal under PEP 440
    assert is_affected("PyPI", "3.2.2", [], ("3.2", "3.2.1")) is False


def test_pypi_ranges_use_pep440_ordering() -> None:
    rng = [_r(("introduced", "3.2"), ("fixed", "3.2.20"), type_="ECOSYSTEM")]
    assert is_affected("PyPI", "3.2.10", rng) is True
    assert is_affected("PyPI", "3.2.20", rng) is False
    assert is_affected("PyPI", "3.2.20.dev1", rng) is True  # a dev release sorts below the fix
    assert is_affected("PyPI", "3.10", rng) is False


_id = st.one_of(st.integers(0, 20).map(str), st.sampled_from(["alpha", "beta", "rc", "x"]))
_ver = st.builds(
    lambda core, pre: ".".join(map(str, core)) + (("-" + ".".join(pre)) if pre else ""),
    st.tuples(st.integers(0, 12), st.integers(0, 12), st.integers(0, 12)),
    st.lists(_id, max_size=3),
)


@settings(max_examples=300, deadline=None)
@given(_ver, _ver, _ver)
def test_semver_total_order_property(a: str, b: str, c: str) -> None:
    assert compare("npm", a, b) == -compare("npm", b, a)
    assert compare("npm", a, a) == 0
    if compare("npm", a, b) <= 0 and compare("npm", b, c) <= 0:
        assert compare("npm", a, c) <= 0


_pep = st.builds(
    lambda epoch, rel, pre, post, dev, local: (
        (f"{epoch}!" if epoch else "")
        + ".".join(map(str, rel))
        + (f"{pre[0]}{pre[1]}" if pre else "")
        + (f".post{post}" if post is not None else "")
        + (f".dev{dev}" if dev is not None else "")
        + (f"+{local}" if local else "")
    ),
    st.integers(0, 2),
    st.lists(st.integers(0, 15), min_size=1, max_size=4),
    st.one_of(st.none(), st.tuples(st.sampled_from(["a", "b", "rc"]), st.integers(0, 9))),
    st.one_of(st.none(), st.integers(0, 9)),
    st.one_of(st.none(), st.integers(0, 9)),
    st.one_of(st.just(""), st.sampled_from(["abc", "abc.5", "5", "1.2", "a1"])),
)


@settings(max_examples=300, deadline=None)
@given(_pep, _pep)
def test_pep440_agrees_with_packaging_when_installed(a: str, b: str) -> None:
    packaging = pytest.importorskip("packaging.version")
    va, vb = packaging.Version(a), packaging.Version(b)
    expected = (va > vb) - (va < vb)
    assert compare("PyPI", a, b) == expected
