"""Version comparison for Maven, RubyGems, NuGet, Debian-family and RPM-family ecosystems."""

from __future__ import annotations

import itertools
import json
from pathlib import Path

import pytest

from app.advisory.model import AffectedRange, Event
from app.advisory.versions import VersionError, compare, is_affected

VEC = Path(__file__).parent / "advisory_vectors"
ECOSYSTEMS = {
    "maven.json": "Maven",
    "rubygems.json": "RubyGems",
    "nuget.json": "NuGet",
    "debian.json": "Debian",
    "rpm.json": "Red Hat",
}


def _load(name: str) -> dict[str, list]:  # type: ignore[type-arg]
    return json.loads((VEC / name).read_text(encoding="utf-8"))


def _cases() -> list[tuple[str, str, str, int]]:
    out: list[tuple[str, str, str, int]] = []
    for file, eco in ECOSYSTEMS.items():
        data = _load(file)
        for a, b in itertools.combinations(data["ordered"], 2):
            out += [(eco, a, b, -1), (eco, b, a, 1)]
        for a, b in data["equal"]:
            out += [(eco, a, b, 0), (eco, b, a, 0)]
    return out


@pytest.mark.parametrize(("eco", "a", "b", "expected"), _cases())
def test_ordering_vectors(eco: str, a: str, b: str, expected: int) -> None:
    assert compare(eco, a, b) == expected


@pytest.mark.parametrize(("file", "eco"), list(ECOSYSTEMS.items()))
def test_invalid_versions_raise(file: str, eco: str) -> None:
    for bad in _load(file)["invalid"]:
        with pytest.raises(VersionError):
            compare(eco, bad, "1.0")
        with pytest.raises(VersionError):
            compare(eco, "1.0", bad)


@pytest.mark.parametrize("eco", list(ECOSYSTEMS.values()))
def test_each_ecosystem_rejects_empty_string(eco: str) -> None:
    with pytest.raises(VersionError):
        compare(eco, "", "1.0")


def test_maven_trailing_zero_equal() -> None:
    assert compare("Maven", "1.0", "1") == 0


def test_maven_qualifier_order() -> None:
    chain = ["1.0-alpha", "1.0-beta", "1.0-rc1", "1.0", "1.0-sp1"]
    for lo, hi in itertools.combinations(chain, 2):
        assert compare("Maven", lo, hi) == -1


def test_rubygems_prerelease_below_release() -> None:
    assert compare("RubyGems", "1.0.a", "1.0") == -1


def test_nuget_four_part_equals_three_part() -> None:
    assert compare("NuGet", "1.0.0.0", "1.0.0") == 0


def test_debian_tilde_sorts_first() -> None:
    assert compare("Debian", "1.0~rc1", "1.0") == -1


def test_debian_epoch_dominates() -> None:
    assert compare("Debian", "1:0.5", "9.9") == 1


def test_rpm_caret_and_tilde() -> None:
    assert compare("Red Hat", "1.0~rc1", "1.0") == -1
    assert compare("Red Hat", "1.0^git1", "1.0") == 1
    assert compare("Red Hat", "1.0^git1", "1.0.1") == -1


@pytest.mark.parametrize("eco", ["Debian", "Ubuntu", "Debian:12", "Ubuntu:22.04"])
def test_debian_family_is_routed_to_debian_rules(eco: str) -> None:
    assert compare(eco, "1.0~rc1", "1.0") == -1


@pytest.mark.parametrize(
    "eco", ["Red Hat", "Red Hat:rhel_8", "Rocky Linux", "AlmaLinux", "SUSE", "openSUSE"]
)
def test_rpm_family_is_routed_to_rpm_rules(eco: str) -> None:
    assert compare(eco, "1.0^git1", "1.0") == 1


def test_is_affected_uses_ecosystem_rules() -> None:
    rng = [AffectedRange("ECOSYSTEM", (Event("introduced", "0"), Event("fixed", "2.0")))]
    assert is_affected("Maven", "2.0-rc-1", rng) is True
    assert is_affected("Maven", "2.0", rng) is False
    deb = [AffectedRange("ECOSYSTEM", (Event("introduced", "0"), Event("fixed", "1:1.2-3")))]
    assert is_affected("Debian:12", "1:1.2-2", deb) is True
    assert is_affected("Debian:12", "9.9", deb) is True  # epoch 0 is below epoch 1
    assert is_affected("Debian:12", "1:1.2-3", deb) is False


def test_total_vector_count_meets_the_phase_gate() -> None:
    # Phase 1 exit gate: at least 500 known edge-case vectors across ecosystems.
    semver_pep = sum(
        len(list(itertools.combinations(_load(f)["ordered"], 2))) * 2 + len(_load(f)["equal"]) * 2
        for f in ("semver.json", "pep440.json")
    )
    assert semver_pep + len(_cases()) >= 500


def test_exact_versions_entry_matches_even_if_unparseable() -> None:
    assert is_affected("PyPI", "2004d", [], versions=["2004d"]) is True
    assert is_affected("PyPI", "2004e", [], versions=["2004d"]) is None


def test_range_without_usable_events_is_unknown() -> None:
    assert is_affected("npm", "1.0.0", [AffectedRange("SEMVER", ())]) is None


def test_limit_star_means_no_upper_limit() -> None:
    rng = AffectedRange("SEMVER", (Event("introduced", "0"), Event("limit", "*")))
    assert is_affected("npm", "9.9.9", [rng]) is True
