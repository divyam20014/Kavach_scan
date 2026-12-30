"""Matching manifest packages against the installed advisory snapshot."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from app.advisory.model import Advisory
from app.advisory.store import AdvisoryStore
from app.scanners.repo_scan.advisory_match import OSV_ECOSYSTEM, match_packages
from app.scanners.repo_scan.manifest_parsers import ManifestPackage
from tests.advisory_helpers import advisory, make_snapshot, pkg, trust, zip_dir


def _adv(adv_id: str, *packages, aliases=(), cvss="", severity="", **kw) -> Advisory:  # type: ignore[no-untyped-def]
    return dataclasses.replace(
        advisory(adv_id, *packages, **kw), aliases=tuple(aliases), cvss=cvss, severity=severity
    )


def _store(tmp_path: Path, advisories: list[Advisory]) -> AdvisoryStore:
    snap, public = make_snapshot(tmp_path / "snap", advisories)
    keys = trust(tmp_path / "data" / "advisory" / "trusted_keys.txt", public)
    store = AdvisoryStore(tmp_path / "data")
    store.install(zip_dir(snap, tmp_path / "snap.zip"), keys)
    return store


def _p(eco: str, name: str, version: str, file: str = "requirements.txt") -> ManifestPackage:
    return ManifestPackage(eco, name, version, file)


def test_vulnerable_pin_matches_with_fix_and_enrichment(tmp_path: Path) -> None:
    store = _store(
        tmp_path,
        [
            _adv(
                "GHSA-1",
                pkg("PyPI", "django", "3.2", "3.2.20"),
                aliases=("CVE-2023-1",),
                severity="high",
                epss=0.42,
                kev=True,
            )
        ],
    )
    result = match_packages([_p("pypi", "Django", "3.2.10")], store)
    (hit,) = result.hits
    assert hit.advisory_id == "GHSA-1" and hit.aliases == ("CVE-2023-1",)
    assert hit.fixed_versions == ("3.2.20",) and hit.severity == "high"
    assert hit.kev is True and hit.epss == 0.42
    assert (hit.package, hit.version, hit.source_file) == ("Django", "3.2.10", "requirements.txt")
    assert result.packages_checked == 1 and not result.unchecked


@pytest.mark.parametrize("version", ["3.2.20", "3.2.21", "4.0.0", "3.1.9"])
def test_fixed_newer_or_older_than_introduced_do_not_match(tmp_path: Path, version: str) -> None:
    store = _store(tmp_path, [_adv("GHSA-1", pkg("PyPI", "django", "3.2", "3.2.20"))])
    assert match_packages([_p("pypi", "django", version)], store).hits == []


def test_same_package_in_two_files_is_two_hits(tmp_path: Path) -> None:
    store = _store(tmp_path, [_adv("GHSA-1", pkg("PyPI", "django"))])
    hits = match_packages(
        [
            _p("pypi", "django", "3.2.10", "a/requirements.txt"),
            _p("pypi", "django", "3.2.10", "b/requirements.txt"),
        ],
        store,
    ).hits
    assert sorted(h.source_file for h in hits) == ["a/requirements.txt", "b/requirements.txt"]


def test_advisories_sharing_an_alias_are_one_hit(tmp_path: Path) -> None:
    store = _store(
        tmp_path,
        [
            _adv("PYSEC-2023-9", pkg("PyPI", "django"), aliases=("CVE-2023-1", "GHSA-1")),
            _adv("GHSA-1", pkg("PyPI", "django"), aliases=("CVE-2023-1",), severity="high"),
            _adv("GHSA-2", pkg("PyPI", "django"), aliases=("CVE-2023-2",), severity="low"),
        ],
    )
    hits = match_packages([_p("pypi", "django", "3.2.10")], store).hits
    assert [h.advisory_id for h in hits] == ["GHSA-1", "GHSA-2"]
    assert set(hits[0].aliases) == {"CVE-2023-1", "PYSEC-2023-9"}


def test_unsupported_and_unparseable_packages_are_reported_not_clean(tmp_path: Path) -> None:
    store = _store(tmp_path, [_adv("GHSA-1", pkg("PyPI", "django"))])
    result = match_packages(
        [
            _p("composer", "laravel/framework", "9.0.0", "composer.lock"),
            _p("npm", "local-lib", "file:../lib", "package-lock.json"),
            _p("pypi", "django", "not a version", "requirements.txt"),
            _p("mystery", "x", "1.0", "x.lock"),
        ],
        store,
    )
    assert result.hits == [] and result.packages_checked == 0
    flat = {label for labels in result.unchecked.values() for label in labels}
    assert flat == {
        "laravel/framework@9.0.0",
        "local-lib@file:../lib",
        "django@not a version",
        "x@1.0",
    }
    assert len(result.unchecked) >= 3  # distinct reasons


def test_exact_versions_listing_matches(tmp_path: Path) -> None:
    from app.advisory.model import AffectedPackage

    listing = AffectedPackage("PyPI", "pytz", "pkg:pypi/pytz", (), ("2004d",))
    store = _store(tmp_path, [_adv("GHSA-9", listing)])
    assert len(match_packages([_p("pypi", "pytz", "2004d")], store).hits) == 1


def test_hits_are_sorted_by_severity_then_id(tmp_path: Path) -> None:
    store = _store(
        tmp_path,
        [
            _adv("GHSA-b", pkg("PyPI", "django"), aliases=("CVE-b",), severity="low"),
            _adv("GHSA-a", pkg("PyPI", "django"), aliases=("CVE-a",), severity="critical"),
            _adv("GHSA-c", pkg("PyPI", "django"), aliases=("CVE-c",), severity="critical"),
        ],
    )
    hits = match_packages([_p("pypi", "django", "3.2.10")], store).hits
    assert [h.advisory_id for h in hits] == ["GHSA-a", "GHSA-c", "GHSA-b"]


def test_max_hits_truncates_and_flags(tmp_path: Path) -> None:
    store = _store(
        tmp_path,
        [_adv(f"GHSA-{i}", pkg("PyPI", "django"), aliases=(f"CVE-{i}",)) for i in range(5)],
    )
    result = match_packages([_p("pypi", "django", "3.2.10")], store, max_hits=3)
    assert len(result.hits) == 3 and result.truncated


def test_each_distinct_package_version_is_looked_up_once(tmp_path: Path) -> None:
    store = _store(tmp_path, [_adv("GHSA-1", pkg("PyPI", "django"))])
    calls: list[tuple[str, str, str]] = []
    real = store.lookup_checked

    def spy(eco: str, name: str, version: str):  # type: ignore[no-untyped-def]
        calls.append((eco, name, version))
        return real(eco, name, version)

    store.lookup_checked = spy  # type: ignore[method-assign]
    packages = [_p("pypi", "django", "3.2.10", f"{i}/requirements.txt") for i in range(100)]
    result = match_packages(packages, store)
    assert len(calls) == 1 and len(result.hits) == 100


def test_ecosystem_mapping_covers_the_parser_ecosystems() -> None:
    assert OSV_ECOSYSTEM["pypi"] == "PyPI" and OSV_ECOSYSTEM["composer"] == "Packagist"
    assert {"cargo", "gem", "hex", "pub", "go", "maven", "nuget", "npm"} <= set(OSV_ECOSYSTEM)


def test_no_snapshot_means_no_hits_and_flag(tmp_path: Path) -> None:
    result = match_packages([_p("pypi", "django", "3.2.10")], AdvisoryStore(tmp_path / "none"))
    assert result.hits == [] and result.snapshot_missing
