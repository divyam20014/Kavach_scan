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
        '{"default": {"django": {"version": "==1.11.0"}, "requests": {"version": ">=2.0"}}}'
    )
    packages, warnings = parse_pipfile_lock(path, "Pipfile.lock")
    assert ("django", "1.11.0") in {(p.name, p.version) for p in packages}
    assert any("requests" in w for w in warnings)


def test_parse_package_lock_json_v2_reads_packages_block(tmp_path: Path) -> None:
    path = tmp_path / "package-lock.json"
    path.write_text(
        '{"packages": {"": {}, "node_modules/lodash": {"version": "4.17.21", "license": "MIT"}}}'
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
    (tmp_path / "poetry.lock").write_text('[[package]]\nname = "django"\nversion = "1.5.0"\n')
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


# ------------------------------------------------------------- advisory snapshot (Phase 2)


def _installed_store(tmp_path: Path, advisories):  # type: ignore[no-untyped-def]
    from app.advisory.store import AdvisoryStore
    from tests.advisory_helpers import make_snapshot, trust, zip_dir

    snap, public = make_snapshot(tmp_path / "snap", advisories)
    keys = trust(tmp_path / "data" / "advisory" / "trusted_keys.txt", public)
    store = AdvisoryStore(tmp_path / "data")
    store.install(zip_dir(snap, tmp_path / "snap.zip"), keys)
    return store


def _snapshot_advisory(adv_id: str = "GHSA-django-1", **kw):  # type: ignore[no-untyped-def]
    import dataclasses

    from tests.advisory_helpers import advisory, pkg

    base = advisory(adv_id, pkg("PyPI", "django", "3.2", "3.2.20"))
    return dataclasses.replace(
        base,
        aliases=("CVE-2023-0001",),
        severity="high",
        cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cwe=("CWE-20",),
        **kw,
    )


def test_scan_uses_the_snapshot_with_severity_and_fix(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "requirements.txt").write_text("django==3.2.10\nflask==2.0.0\n")
    store = _installed_store(tmp_path, [_snapshot_advisory()])
    findings, packages, warnings = scan(repo_dir, NoCveCatalog(), advisories=store)
    (f,) = findings
    assert f.from_snapshot and f.advisory_id == "GHSA-django-1" and f.cve_id == "CVE-2023-0001"
    assert f.severity == Severity.HIGH and f.confidence == Confidence.PROBABLE
    assert f.fixed_versions == ("3.2.20",) and f.cwe_ids == ("CWE-20",)
    assert f.catalog_id == "advisory-snapshot" and f.catalog_version == "2026.12.30"
    assert len(packages) == 2 and not any("not checked" in w for w in warnings)


def test_snapshot_takes_precedence_over_the_legacy_catalog(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "requirements.txt").write_text("django==1.11.0\n")  # legacy catalog hit only
    store = _installed_store(tmp_path, [_snapshot_advisory()])
    findings, _p, warnings = scan(repo_dir, FakeCatalog(), advisories=store)
    assert findings == []  # the snapshot has nothing for 1.11.0; the catalog is not consulted
    assert any("snapshot" in w and "catalog" in w for w in warnings)


def test_unchecked_packages_are_reported_in_warnings(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "requirements.txt").write_text("django==3.2.10\n")
    (repo_dir / "composer.lock").write_text(
        '{"packages": [{"name": "laravel/framework", "version": "9.0.0"}]}'
    )
    store = _installed_store(tmp_path, [_snapshot_advisory()])
    _f, _p, warnings = scan(repo_dir, NoCveCatalog(), advisories=store)
    assert any(
        "1 package" in w and "not checked" in w and "laravel/framework@9.0.0" in w for w in warnings
    )


def test_stale_snapshot_warns_but_still_matches(tmp_path: Path) -> None:
    from app.advisory.store import AdvisoryStore
    from tests.advisory_helpers import advisory, make_snapshot, pkg, trust, zip_dir

    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "requirements.txt").write_text("django==3.2.10\n")
    snap, public = make_snapshot(
        tmp_path / "snap", [advisory("GHSA-1", pkg("PyPI", "django"))], built_days_ago=90
    )
    keys = trust(tmp_path / "data" / "advisory" / "trusted_keys.txt", public)
    store = AdvisoryStore(tmp_path / "data")
    store.install(zip_dir(snap, tmp_path / "s.zip"), keys)
    findings, _p, warnings = scan(repo_dir, NoCveCatalog(), advisories=store)
    assert len(findings) == 1
    assert any("90 days old" in w for w in warnings)


def test_no_snapshot_and_no_catalog_points_at_the_import(tmp_path: Path) -> None:
    from app.advisory.store import AdvisoryStore

    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "requirements.txt").write_text("django==3.2.10\n")
    _f, _p, warnings = scan(repo_dir, NoCveCatalog(), advisories=AdvisoryStore(tmp_path / "none"))
    assert any("advisory-snapshot/import" in w for w in warnings)


def test_snapshot_finding_cap_warns(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from app.scanners.repo_scan import dependency_scanner

    monkeypatch.setattr(dependency_scanner, "MAX_FINDINGS", 1)
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "requirements.txt").write_text("django==3.2.10\n")
    import dataclasses

    a = _snapshot_advisory("GHSA-a")
    b = dataclasses.replace(_snapshot_advisory("GHSA-b"), aliases=("CVE-2023-0002",))
    store = _installed_store(tmp_path, [a, b])
    findings, _p, warnings = scan(repo_dir, NoCveCatalog(), advisories=store)
    assert len(findings) == 1 and any("finding limit" in w for w in warnings)


def test_codeguard_dependency_engine_runs_on_a_snapshot_without_a_catalog(tmp_path: Path) -> None:
    from app.codeguard import engine

    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "requirements.txt").write_text("django==3.2.10\n")
    store = _installed_store(tmp_path, [_snapshot_advisory()])
    res = engine.run_scan(
        repo_dir,
        ["dependencies"],
        sbom=False,
        intelligence=False,
        git_log=lambda: None,
        catalog=NoCveCatalog(),
        advisories=store,
    )
    (finding,) = [f for f in res.findings if f.engine == "dependencies"]
    assert finding.severity == "high" and finding.rule_id == "CVE-2023-0001"
    assert [s.status for s in res.statuses if s.name == "dependencies"] != ["skipped"]
    assert finding.extra["fixed_versions"] == "3.2.20" and finding.extra["kev"] == "false"
    assert finding.extra["advisory"] == "GHSA-django-1" and finding.extra["cvss"].startswith("CVSS:3.1")
    assert "3.2.20" in finding.remediation and finding.cwe == [20]
