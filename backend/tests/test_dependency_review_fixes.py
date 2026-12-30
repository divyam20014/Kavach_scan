"""Regressions found by the whole-branch review of the Phase 2 dependency scanner."""

from __future__ import annotations

import dataclasses
import threading
from datetime import UTC, datetime
from pathlib import Path

import pytest

from app.advisory.snapshot import SnapshotReader
from app.advisory.store import AdvisoryStore
from app.codeguard import engine
from app.codeguard.intel import sbom
from app.models.common import Confidence, Severity, new_id
from app.scanners.repo_scan.advisory_match import match_packages
from app.scanners.repo_scan.dependency_scanner import DependencyFinding, scan
from app.scanners.repo_scan.findings import RepoScanFindingWriter
from app.scanners.repo_scan.manifest_parsers import ManifestPackage, parse_poetry_lock
from app.scanners.repo_scan.manifest_parsers_more import parse_cargo_lock, parse_gemfile_lock
from app.scanners.webapp.components import NoCveCatalog
from app.storage.repository import StorageRepository
from tests.advisory_helpers import advisory, make_snapshot, pkg, trust, zip_dir
from tests.conftest import make_project


def _store(tmp_path: Path, advisories, *, built_days_ago: int = 0, version: str = "2026.12.30"):  # type: ignore[no-untyped-def]
    snap, public = make_snapshot(
        tmp_path / f"snap-{version}", advisories, built_days_ago=built_days_ago, version=version
    )
    keys = trust(tmp_path / "data" / "advisory" / "trusted_keys.txt", public)
    store = AdvisoryStore(tmp_path / "data")
    store.install(zip_dir(snap, tmp_path / f"snap-{version}.zip"), keys)
    return store, keys


def _p(
    name: str, version: str, file: str = "requirements.txt", eco: str = "pypi"
) -> ManifestPackage:
    return ManifestPackage(eco, name, version, file)


# I1 -------------------------------------------------------------------------------------------
def test_scan_level_warnings_come_before_parser_warnings(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text(
        "django==3.2.10\n" + "".join(f"lib{i}>=1.0\n" for i in range(25)), encoding="utf-8"
    )
    (repo / "composer.lock").write_text(
        '{"packages": [{"name": "laravel/framework", "version": "9.0.0"}]}', encoding="utf-8"
    )
    store, _ = _store(tmp_path, [advisory("GHSA-1", pkg("PyPI", "django"))], built_days_ago=90)
    _f, _p_, warnings = scan(repo, NoCveCatalog(), advisories=store)
    assert len(warnings) > 25
    assert "days old" in warnings[0] or "days old" in warnings[1]
    assert any("not checked" in w for w in warnings[:3])


def test_codeguard_engine_keeps_stale_and_unchecked_warnings_under_its_cap(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text(
        "django==3.2.10\n" + "".join(f"lib{i}>=1.0\n" for i in range(25)), encoding="utf-8"
    )
    (repo / "composer.lock").write_text(
        '{"packages": [{"name": "laravel/framework", "version": "9.0.0"}]}', encoding="utf-8"
    )
    store, _ = _store(tmp_path, [advisory("GHSA-1", pkg("PyPI", "django"))], built_days_ago=90)
    res = engine.run_scan(
        repo,
        ["dependencies"],
        sbom=False,
        intelligence=False,
        git_log=lambda: None,
        catalog=NoCveCatalog(),
        advisories=store,
    )
    (status,) = [s for s in res.statuses if s.name == "dependencies"]
    assert any("not checked" in w for w in status.warnings)
    assert any("days old" in w for w in status.warnings)


# I2 -------------------------------------------------------------------------------------------
def test_snapshot_removed_mid_scan_leaves_the_rest_unchecked_not_clean(tmp_path: Path) -> None:
    store, _ = _store(tmp_path, [advisory("GHSA-1", pkg("PyPI", "django"))])
    real = store.lookup_checked
    calls: list[str] = []

    def spy(eco: str, name: str, version: str):  # type: ignore[no-untyped-def]
        calls.append(name)
        if len(calls) == 2:
            store.remove()
        return real(eco, name, version)

    store.lookup_checked = spy  # type: ignore[method-assign]
    result = match_packages([_p("flask", "2.0.0"), _p("django", "3.2.10")], store)
    assert result.hits == []
    flat = {label for labels in result.unchecked.values() for label in labels}
    assert "django@3.2.10" in flat
    assert any("unavailable" in reason for reason in result.unchecked)


def test_snapshot_replaced_mid_scan_is_flagged(tmp_path: Path) -> None:
    store, keys = _store(tmp_path, [advisory("GHSA-1", pkg("PyPI", "django"))])
    snap2, public2 = make_snapshot(
        tmp_path / "snap2", [advisory("GHSA-2", pkg("PyPI", "flask"))], version="2027.01.01"
    )
    trust(keys, public2)
    archive2 = zip_dir(snap2, tmp_path / "snap2.zip")
    real = store.lookup_checked
    state = {"n": 0}

    def spy(eco: str, name: str, version: str):  # type: ignore[no-untyped-def]
        state["n"] += 1
        if state["n"] == 2:
            AdvisoryStore(tmp_path / "data").install(archive2, keys)
        return real(eco, name, version)

    store.lookup_checked = spy  # type: ignore[method-assign]
    result = match_packages([_p("a", "1.0"), _p("django", "3.2.10")], store)
    assert any("changed during the scan" in w for w in result.warnings)


# I3 -------------------------------------------------------------------------------------------
def test_lookup_checked_returns_the_unknown_count_with_the_result(tmp_path: Path) -> None:
    store, _ = _store(
        tmp_path,
        [
            advisory("GHSA-1", pkg("PyPI", "django", "3.2", "not a version!!")),
            advisory("GHSA-2", pkg("PyPI", "flask", "1.0", "1.1")),
        ],
    )
    first = store.lookup_checked("PyPI", "django", "3.2.10")
    second = store.lookup_checked("PyPI", "flask", "5.0")
    assert first.unknown == 1 and first.matches == []
    assert second.unknown == 0 and second.matches == []
    assert first.unknown == 1  # a later call cannot change an earlier result


def test_matcher_reports_a_package_with_uncomparable_advisories(tmp_path: Path) -> None:
    store, _ = _store(
        tmp_path, [advisory("GHSA-1", pkg("PyPI", "django", "3.2", "not a version!!"))]
    )
    result = match_packages([_p("django", "3.2.10")], store)
    assert any("could not be compared" in r for r in result.unchecked)


def test_shard_cache_survives_concurrent_lookups_with_a_tiny_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.advisory import snapshot as snapshot_module

    snap, _ = make_snapshot(
        tmp_path / "snap", [advisory(f"GHSA-{i}", pkg("PyPI", f"pkg-{i}")) for i in range(300)]
    )
    monkeypatch.setattr(snapshot_module, "SHARD_CACHE_BYTES", 1)
    reader = SnapshotReader(snap)
    errors: list[BaseException] = []

    def work() -> None:
        try:
            for i in range(300):
                assert len(reader.lookup("PyPI", f"pkg-{i}")) == 1
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=work) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors


# I4 -------------------------------------------------------------------------------------------
def _project(repo: StorageRepository) -> str:
    return repo.create_project(make_project()).project_id


def _finding(**over):  # type: ignore[no-untyped-def]
    base = dict(
        cve_id="CVE-2023-1",
        pkg_name="django",
        pkg_version="3.2.10",
        ecosystem="pypi",
        source_file="requirements.txt",
        affected_range="x",
        match_kind="exact",
        catalog_id="advisory-snapshot",
        catalog_version="1",
        catalog_date="d",
        advisory_id="GHSA-1",
        aliases=("CVE-2023-1",),
        severity_label="medium",
        summary="s",
        from_snapshot=True,
    )
    base.update(over)
    return DependencyFinding(**base)


def test_reobserved_snapshot_finding_picks_up_new_severity_fix_and_kev(
    repo: StorageRepository,
) -> None:
    pid = _project(repo)
    first = RepoScanFindingWriter(repo, pid, new_id("scan")).write_dependency_cve(_finding())
    assert repo.get_finding(pid, first).severity == Severity.MEDIUM
    second = RepoScanFindingWriter(repo, pid, new_id("scan")).write_dependency_cve(
        _finding(
            severity_label="critical",
            fixed_versions=("3.2.20",),
            kev=True,
            epss=0.9,
            catalog_version="2",
        )
    )
    assert second == first
    updated = repo.get_finding(pid, first)
    assert updated.severity == Severity.CRITICAL
    assert "3.2.20" in updated.summary and "Known exploited" in updated.summary


def test_reobserved_codeguard_dependency_finding_is_refreshed(repo: StorageRepository) -> None:
    from app.codeguard.model import EngineFinding
    from app.codeguard.runner import CodeGuardFindingWriter

    pid = _project(repo)

    def ef(severity: str, message: str, fix: str) -> EngineFinding:
        return EngineFinding(
            rule_id="CVE-2023-1",
            engine="dependencies",
            title="CVE-2023-1: django 3.2.10",
            message=message,
            severity=severity,
            confidence="probable",
            path="requirements.txt",
            line=0,
            cwe=[1395],
            category="dependencies",
            remediation=fix,
            extra={"snapshot": "1", "package": "django", "version": "3.2.10"},
            anchor="GHSA-1|django|3.2.10|requirements.txt",
        )

    w1 = CodeGuardFindingWriter(repo, pid, new_id("scan"))
    first = w1.write_engine(ef("medium", "old text", "no fix"))
    w2 = CodeGuardFindingWriter(repo, pid, new_id("scan"))
    second = w2.write_engine(ef("critical", "new text fixed in 3.2.20", "Upgrade to 3.2.20"))
    assert second == first
    updated = repo.get_finding(pid, first)
    assert updated.severity == Severity.CRITICAL and "3.2.20" in updated.summary
    assert "3.2.20" in updated.remediation


# I5 -------------------------------------------------------------------------------------------
GEMFILE_MULTI = """\
GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.13.0)
    nokogiri (1.13.0-x86_64-linux)
    nokogiri (1.13.0-arm64-darwin)
    rack (2.2.4)
"""


def test_gemfile_platform_variants_are_one_package(tmp_path: Path) -> None:
    path = tmp_path / "Gemfile.lock"
    path.write_text(GEMFILE_MULTI, encoding="utf-8")
    packages, _ = parse_gemfile_lock(path, "Gemfile.lock")
    assert [(p.name, p.version) for p in packages] == [("nokogiri", "1.13.0"), ("rack", "2.2.4")]


def test_the_matcher_reports_a_duplicated_package_once_per_file(tmp_path: Path) -> None:
    store, _ = _store(tmp_path, [advisory("GHSA-1", pkg("PyPI", "django"))])
    result = match_packages([_p("django", "3.2.10"), _p("django", "3.2.10")], store)
    assert len(result.hits) == 1


# I6 -------------------------------------------------------------------------------------------
@pytest.mark.parametrize("body", ["x = " + "9" * 5000 + "\n", "[" * 5000 + "\n"])
def test_hostile_toml_lockfiles_warn_instead_of_raising(tmp_path: Path, body: str) -> None:
    for parser, name in ((parse_cargo_lock, "Cargo.lock"), (parse_poetry_lock, "poetry.lock")):
        path = tmp_path / name
        path.write_text(body, encoding="utf-8")
        packages, warnings = parser(path, name)
        assert packages == [] and any("could not parse" in w for w in warnings)


# I7 / I8 --------------------------------------------------------------------------------------
def _comp(name: str, version: str) -> sbom.Component:
    return sbom.Component("pypi", name, version, sbom.purl("pypi", name, version))


def test_cyclonedx_recommends_the_fix_for_each_affected_component() -> None:
    comps = [_comp("django", "3.2.10"), _comp("django", "4.0.1")]
    adv = [
        {
            "id": "CVE-1",
            "package": "django",
            "version": "3.2.10",
            "severity": "high",
            "description": "d",
            "fixed_versions": "3.2.20",
        },
        {
            "id": "CVE-1",
            "package": "django",
            "version": "4.0.1",
            "severity": "high",
            "description": "d",
            "fixed_versions": "4.0.5",
        },
    ]
    doc = sbom.to_cyclonedx(
        comps,
        adv,
        subject="s",
        scan_id="x",
        tool_version="1",
        created=datetime(2026, 12, 30, tzinfo=UTC),
    )
    (v,) = doc["vulnerabilities"]
    text = v["recommendation"]
    assert "django 3.2.10" in text and "3.2.20" in text
    assert "django 4.0.1" in text and "4.0.5" in text
    assert text.index("4.0.1") > text.index("3.2.20")


@pytest.mark.parametrize(
    ("eco", "expected"),
    [
        ("cargo", "pkg:cargo/serde@1.0.1"),
        ("gem", "pkg:gem/rack@1.0.1"),
        ("hex", "pkg:hex/jason@1.0.1"),
        ("pub", "pkg:pub/async@1.0.1"),
    ],
)
def test_purls_for_the_new_ecosystems(eco: str, expected: str) -> None:
    name = expected.split("/")[1].split("@")[0]
    assert sbom.purl(eco, name, "1.0.1") == expected


_ = (Confidence, dataclasses)
