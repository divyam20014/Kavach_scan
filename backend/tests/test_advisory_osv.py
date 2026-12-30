"""Advisory model and OSV parser."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.advisory.model import Event, build_purl, normalize_name
from app.advisory.osv import AdvisoryParseError, parse_osv

FIX = Path(__file__).parent / "advisory_fixtures"


def _read(name: str) -> str:
    return (FIX / name).read_text(encoding="utf-8")


def test_pypi_record_maps_ids_ranges_and_purl() -> None:
    adv = parse_osv(_read("osv_pypi.json"), source="osv", license="CC-BY-4.0")
    assert adv is not None
    assert adv.id == "GHSA-test-0001-aaaa"
    assert adv.aliases == ("CVE-2099-0001",)
    assert adv.source == "osv" and adv.license == "CC-BY-4.0"
    pkg = adv.packages[0]
    assert (pkg.ecosystem, pkg.name, pkg.purl) == ("PyPI", "Django", "pkg:pypi/django")
    events = pkg.ranges[0].events
    assert events == (Event("introduced", "3.2"), Event("fixed", "3.2.20"))
    assert pkg.ranges[0].type == "ECOSYSTEM"


def test_severity_cvss_and_cwe_are_extracted() -> None:
    adv = parse_osv(_read("osv_pypi.json"))
    assert adv is not None
    assert adv.severity == "high"
    assert adv.cvss.startswith("CVSS:3.1/")
    assert adv.cwe == ("CWE-20",)
    assert adv.references == ("https://example.invalid/advisory/1",)
    assert (adv.published, adv.modified) == ("2023-05-01T00:00:00Z", "2023-06-01T00:00:00Z")


def test_explicit_versions_list_is_kept() -> None:
    adv = parse_osv(_read("osv_pypi.json"))
    assert adv is not None
    assert adv.packages[0].versions == ("3.2", "3.2.1", "3.2.19")


def test_last_affected_event_and_missing_purl_is_built() -> None:
    adv = parse_osv(_read("osv_npm.json"))
    assert adv is not None
    pkg = adv.packages[0]
    assert pkg.purl == "pkg:npm/%40scope/pkg"
    assert pkg.ranges[0].events[-1] == Event("last_affected", "1.4.2")
    assert pkg.ranges[0].type == "SEMVER"


def test_git_only_record_returns_none() -> None:
    assert parse_osv(_read("osv_git_only.json")) is None


def test_withdrawn_record_keeps_withdrawn_timestamp() -> None:
    adv = parse_osv(_read("osv_withdrawn.json"))
    assert adv is not None
    assert adv.withdrawn == "2023-07-01T00:00:00Z"


@pytest.mark.parametrize("text", ["", "{", "[]", '{"summary": "no id"}', '{"id": ""}'])
def test_invalid_json_and_missing_id_raise_parse_error(text: str) -> None:
    with pytest.raises(AdvisoryParseError):
        parse_osv(text)


def test_unknown_fields_are_tolerated() -> None:
    adv = parse_osv(
        '{"id": "X-1", "brand_new_field": {"a": 1}, "affected": ['
        '{"package": {"ecosystem": "PyPI", "name": "a"}, "versions": ["1.0"],'
        ' "ecosystem_specific": {"z": 1}}]}'
    )
    assert adv is not None and adv.packages[0].versions == ("1.0",)


@pytest.mark.parametrize(
    ("eco", "name", "expected"),
    [
        ("PyPI", "typing_extensions", "typing-extensions"),
        ("PyPI", "PyYAML", "pyyaml"),
        ("PyPI", "Django", "django"),
        ("PyPI", "a.b__c", "a-b-c"),
        ("npm", "@Scope/Pkg", "@scope/pkg"),
        ("crates.io", "Serde", "serde"),
        ("Go", "GitHub.com/X/Y", "GitHub.com/X/Y"),
        ("Maven", "org.Example:Lib", "org.Example:Lib"),
    ],
)
def test_normalize_name_variants(eco: str, name: str, expected: str) -> None:
    assert normalize_name(eco, name) == expected


@pytest.mark.parametrize(
    ("eco", "name", "purl"),
    [
        ("PyPI", "Django", "pkg:pypi/django"),
        ("npm", "@scope/pkg", "pkg:npm/%40scope/pkg"),
        ("npm", "left-pad", "pkg:npm/left-pad"),
        ("Maven", "org.example:lib", "pkg:maven/org.example/lib"),
        ("Go", "github.com/x/y", "pkg:golang/github.com/x/y"),
        ("crates.io", "serde", "pkg:cargo/serde"),
        ("RubyGems", "rails", "pkg:gem/rails"),
        ("NuGet", "Newtonsoft.Json", "pkg:nuget/newtonsoft.json"),
        ("Packagist", "laravel/framework", "pkg:composer/laravel/framework"),
        ("Mystery", "thing", "pkg:generic/thing"),
    ],
)
def test_build_purl(eco: str, name: str, purl: str) -> None:
    assert build_purl(eco, name) == purl
