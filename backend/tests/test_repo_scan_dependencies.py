"""Custom dependency scanner (replaces Trivy's `vuln` scanner and its package-inventory
step): manifest parsing for each supported ecosystem, CVE matching against an injected
catalog, and the SBOM inventory."""

from __future__ import annotations

from pathlib import Path

from app.models.common import Confidence, Severity
from app.scanners.repo_scan.dependency_scanner import DependencyScanError, scan
from app.scanners.repo_scan.manifest_parsers import (
    parse_go_mod,
    parse_package_lock_json,
    parse_pipfile_lock,
    parse_poetry_lock,
    parse_requirements_txt,
)
from app.scanners.webapp.components import CveMatch, NoCveCatalog


class FakeCatalog:
    catalog_id = "local-test"
    catalog_version = "2026.10"
    updated_at = "2026-10-01"
    stale = False

    @property
    def available(self) -> bool:
        return True

    def match(self, product: str, version: str) -> list[CveMatch]:
        if product.lower() == "django" and version == "1.11.0":
            return [
                CveMatch(
                    "CVE-2019-14234",
                    "django",
                    version,
                    "exact",
                    "==1.11.0",
                    self.catalog_id,
                    self.catalog_version,
                )
            ]
        if product.lower() == "django" and version.startswith("1."):
            return [
                CveMatch(
                    "CVE-2021-33203",
                    "django",
                    version,
                    "range",
                    "<2.0",
                    self.catalog_id,
                    self.catalog_version,
                )
            ]
        return []


# ---------------------------------------------------------------------- manifest parsers


def test_parse_requirements_txt_reads_pinned_packages(tmp_path: Path) -> None:
    path = tmp_path / "requirements.txt"
    path.write_text("django==1.11.0\n# a comment\nrequests>=2.0\nflask[extra]==2.1.0\n")
    packages, warnings = parse_requirements_txt(path, "requirements.txt")
    names = {(p.name, p.version) for p in packages}
    assert ("django", "1.11.0") in names
    assert ("flask", "2.1.0") in names
    assert any("range" in w for w in warnings)  # requests>=2.0 is not pinned


def test_parse_poetry_lock_reads_package_table(tmp_path: Path) -> None:
    path = tmp_path / "poetry.lock"
    path.write_text(
        '[[package]]\nname = "django"\nversion = "1.11.0"\n\n'
        '[[package]]\nname = "requests"\nversion = "2.31.0"\n'
    )
    packages, warnings = parse_poetry_lock(path, "poetry.lock")
    assert warnings == []
    assert {(p.name, p.version) for p in packages} == {
        ("django", "1.11.0"),
        ("requests", "2.31.0"),
    }


def test_parse_poetry_lock_malformed_toml_is_a_warning_not_a_crash(tmp_path: Path) -> None:
    path = tmp_path / "poetry.lock"
    path.write_text("this is not [ valid toml")
    packages, warnings = parse_poetry_lock(path, "poetry.lock")
    assert packages == []
    assert warnings


def test_parse_pipfile_lock_reads_exact_pins_and_warns_on_ranges(tmp_path: Path) -> None:
    path = tmp_path / "Pipfile.lock"
    path.write_text(
        '{"default": {"django": {"version": "==1.11.0"}, '
        '"requests": {"version": ">=2.0"}}}'
    )
    packages, warnings = parse_pipfile_lock(path, "Pipfile.lock")
    assert ("django", "1.11.0") in {(p.name, p.version) for p in packages}
    assert any("requests" in w for w in warnings)


def test_parse_package_lock_json_v2_reads_packages_block(tmp_path: Path) -> None:
    path = tmp_path / "package-lock.json"
    path.write_text(
        '{"packages": {"": {}, "node_modules/lodash": '
        '{"version": "4.17.21", "license": "MIT"}}}'
    )
    packages, warnings = parse_package_lock_json(path, "package-lock.json")
    assert warnings == []
    assert len(packages) == 1
    assert packages[0].name == "lodash"
    assert packages[0].version == "4.17.21"
    assert packages[0].license == "MIT"


def test_parse_package_lock_json_v1_reads_nested_dependencies(tmp_path: Path) -> None:
    path = tmp_path / "package-lock.json"
    path.write_text(
        '{"dependencies": {"lodash": {"version": "4.17.21", '
        '"dependencies": {"inner": {"version": "1.0.0"}}}}}'
    )
    packages, _ = parse_package_lock_json(path, "package-lock.json")
    names = {(p.name, p.version) for p in packages}
    assert ("lodash", "4.17.21") in names
    assert ("inner", "1.0.0") in names


def test_parse_go_mod_reads_require_block_and_single_line(tmp_path: Path) -> None:
    path = tmp_path / "go.mod"
    path.write_text(
        "module example.com/app\n\ngo 1.21\n\n"
        "require github.com/pkg/errors v0.9.1\n\n"
        "require (\n\tgithub.com/stretchr/testify v1.9.0\n)\n"
    )
    packages, _ = parse_go_mod(path, "go.mod")
    names = {(p.name, p.version) for p in packages}
    assert ("github.com/pkg/errors", "v0.9.1") in names
    assert ("github.com/stretchr/testify", "v1.9.0") in names


def test_malformed_json_manifest_is_a_warning_not_a_crash(tmp_path: Path) -> None:
    path = tmp_path / "package-lock.json"
    path.write_text("not json at all")
    packages, warnings = parse_package_lock_json(path, "package-lock.json")
    assert packages == []
    assert warnings


# ---------------------------------------------------------------------- dependency_scanner.scan


def test_scan_matches_an_exact_pinned_package_against_the_catalog(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("django==1.11.0\n")
    findings, packages, warnings = scan(tmp_path, FakeCatalog())
    assert len(findings) == 1
    f = findings[0]
    assert f.cve_id == "CVE-2019-14234"
    assert f.pkg_name == "django"
    assert f.match_kind == "exact"
    assert f.confidence == Confidence.PROBABLE
    # This application never invents a severity from a bare CVE ID.
    assert f.severity == Severity.INFORMATIONAL
    assert len(packages) == 1
    assert warnings == []


def test_range_match_stays_at_needs_review_confidence(tmp_path: Path) -> None:
    (tmp_path / "poetry.lock").write_text(
        '[[package]]\nname = "django"\nversion = "1.5.0"\n'
    )
    findings, _, _ = scan(tmp_path, FakeCatalog())
    assert len(findings) == 1
    assert findings[0].match_kind == "range"
    assert findings[0].confidence == Confidence.NEEDS_REVIEW


def test_no_catalog_imported_is_disclosed_as_a_warning_never_a_silent_pass(
    tmp_path: Path,
) -> None:
    (tmp_path / "requirements.txt").write_text("django==1.11.0\n")
    findings, packages, warnings = scan(tmp_path, NoCveCatalog())
    assert findings == []
    assert len(packages) == 1  # inventory is still collected
    assert any("No local CVE catalog" in w for w in warnings)


def test_clean_package_produces_no_finding(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("flask==2.1.0\n")
    findings, packages, _ = scan(tmp_path, FakeCatalog())
    assert findings == []
    assert len(packages) == 1


def test_scanning_a_non_directory_raises(tmp_path: Path) -> None:
    file_path = tmp_path / "not_a_dir.txt"
    file_path.write_text("x\n")
    try:
        scan(file_path, NoCveCatalog())
    except DependencyScanError:
        pass
    else:
        raise AssertionError("expected DependencyScanError")


def test_checkpoint_is_invoked_during_the_scan(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("django==1.11.0\n")
    calls = []
    scan(tmp_path, FakeCatalog(), checkpoint=lambda: calls.append(1))
    assert calls
