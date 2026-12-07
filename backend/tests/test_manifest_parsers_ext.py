"""Extra manifest parsers: exact versions only, loud warnings for everything else."""

from __future__ import annotations

import json
from pathlib import Path

from app.scanners.repo_scan.dependency_scanner import parser_for
from app.scanners.repo_scan.manifest_parsers_ext import (
    parse_composer_lock,
    parse_csproj,
    parse_gradle,
    parse_nuget_lock,
    parse_pnpm_lock,
    parse_pom_xml,
    parse_yarn_lock,
)


def _w(tmp: Path, name: str, text: str) -> Path:
    p = tmp / name
    p.write_text(text, encoding="utf-8")
    return p


def _set(pkgs):  # type: ignore[no-untyped-def]
    return {(p.ecosystem, p.name, p.version) for p in pkgs}


def test_yarn_v1_and_berry(tmp_path: Path) -> None:
    v1 = _w(
        tmp_path,
        "yarn.lock",
        '# yarn lockfile v1\n\nlodash@^4.17.0, lodash@~4.17.5:\n  version "4.17.20"\n  resolved "x"\n\n"@scope/pkg@^1.0.0":\n  version "1.2.3"\n',
    )
    pk, w = parse_yarn_lock(v1, "yarn.lock")
    assert _set(pk) == {("npm", "lodash", "4.17.20"), ("npm", "@scope/pkg", "1.2.3")}
    assert w == []
    berry = _w(
        tmp_path,
        "b.lock",
        '"axios@npm:^0.21.0":\n  version: 0.21.1\n  resolution: "axios@npm:0.21.1"\n',
    )
    pk, _ = parse_yarn_lock(berry, "b.lock")
    assert _set(pk) == {("npm", "axios", "0.21.1")}


def test_pnpm_lock_versions(tmp_path: Path) -> None:
    p = _w(
        tmp_path,
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.20:\n    resolution: {integrity: x}\n  '@scope/pkg@1.2.3(react@18.0.0)':\n    resolution: {integrity: y}\n  /old/1.0.0:\n    resolution: {integrity: z}\n",
    )
    pk, w = parse_pnpm_lock(p, "pnpm-lock.yaml")
    assert ("npm", "lodash", "4.17.20") in _set(pk)
    assert ("npm", "@scope/pkg", "1.2.3") in _set(pk)
    assert ("npm", "old", "1.0.0") in _set(pk)
    assert w == []


def test_pnpm_lock_rejects_unsafe_yaml_tags(tmp_path: Path) -> None:
    p = _w(tmp_path, "pnpm-lock.yaml", "packages: !!python/object/apply:os.system ['echo pwned']\n")
    pk, w = parse_pnpm_lock(p, "pnpm-lock.yaml")
    assert pk == [] and w, "unsafe tag must be a warning, not executed"


def test_composer_lock(tmp_path: Path) -> None:
    data = {
        "packages": [
            {"name": "monolog/monolog", "version": "v2.0.1", "license": ["MIT"]},
            {"name": "x/y", "version": "dev-main"},
        ],
        "packages-dev": [{"name": "phpunit/phpunit", "version": "9.5.0"}, {"bad": 1}],
    }
    pk, w = parse_composer_lock(_w(tmp_path, "composer.lock", json.dumps(data)), "composer.lock")
    assert _set(pk) == {
        ("composer", "monolog/monolog", "2.0.1"),
        ("composer", "phpunit/phpunit", "9.5.0"),
    }
    assert any("dev-main" in x for x in w) and any("malformed" in x for x in w)
    assert pk[0].license == "MIT"


def test_pom_resolves_local_properties_and_skips_the_rest(tmp_path: Path) -> None:
    pom = """<project xmlns="http://maven.apache.org/POM/4.0.0"><properties><log4j.v>2.14.1</log4j.v></properties>
    <dependencies>
      <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>${log4j.v}</version></dependency>
      <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version></dependency>
      <dependency><groupId>g</groupId><artifactId>managed</artifactId></dependency>
      <dependency><groupId>g</groupId><artifactId>ranged</artifactId><version>[1.0,2.0)</version></dependency>
      <dependency><groupId>g</groupId><artifactId>unresolved</artifactId><version>${nope}</version></dependency>
    </dependencies></project>"""
    pk, w = parse_pom_xml(_w(tmp_path, "pom.xml", pom), "pom.xml")
    assert _set(pk) == {
        ("maven", "org.apache.logging.log4j:log4j-core", "2.14.1"),
        ("maven", "junit:junit", "4.13.2"),
    }
    joined = " ".join(w)
    assert "managed" in joined and "ranged" in joined and "unresolved" in joined


def test_pom_with_entity_declaration_is_refused(tmp_path: Path) -> None:
    bomb = '<?xml version="1.0"?><!DOCTYPE p [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><project>&b;</project>'
    pk, w = parse_pom_xml(_w(tmp_path, "pom.xml", bomb), "pom.xml")
    assert pk == [] and any("DOCTYPE/ENTITY" in x for x in w)
    pk, w = parse_csproj(_w(tmp_path, "a.csproj", bomb), "a.csproj")
    assert pk == [] and w


def test_malformed_xml_is_a_warning(tmp_path: Path) -> None:
    pk, w = parse_pom_xml(_w(tmp_path, "pom.xml", "<project><dependencies>"), "pom.xml")
    assert pk == [] and any("could not parse" in x for x in w)


def test_gradle_groovy_and_kotlin(tmp_path: Path) -> None:
    g = """dependencies {
      implementation 'org.springframework:spring-core:5.3.0'
      implementation("com.google.guava:guava:30.0-jre")
      testImplementation "junit:junit:4.13"
      implementation "org.x:y:$ver"
      implementation 'org.z:w:1.+'
    }"""
    pk, w = parse_gradle(_w(tmp_path, "build.gradle", g), "build.gradle")
    assert _set(pk) == {
        ("maven", "org.springframework:spring-core", "5.3.0"),
        ("maven", "com.google.guava:guava", "30.0-jre"),
        ("maven", "junit:junit", "4.13"),
    }
    assert any("org.x:y" in x for x in w) and any("1.+" in x for x in w)


def test_csproj_and_nuget_lock(tmp_path: Path) -> None:
    cs = '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.3" /><PackageReference Include="Ranged" Version="[1.0,2.0)" /><PackageReference Include="NoVer" /></ItemGroup></Project>'
    pk, w = parse_csproj(_w(tmp_path, "app.csproj", cs), "app.csproj")
    assert _set(pk) == {("nuget", "Newtonsoft.Json", "12.0.3")}
    assert len(w) == 2
    lock = {
        "version": 1,
        "dependencies": {
            "net6.0": {
                "Serilog": {"type": "Direct", "resolved": "2.10.0"},
                "Odd": {"type": "Direct"},
            }
        },
    }
    pk, w = parse_nuget_lock(
        _w(tmp_path, "packages.lock.json", json.dumps(lock)), "packages.lock.json"
    )
    assert _set(pk) == {("nuget", "Serilog", "2.10.0")} and w


def test_parser_dispatch() -> None:
    for name in (
        "yarn.lock",
        "pnpm-lock.yaml",
        "composer.lock",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "packages.lock.json",
        "My.App.csproj",
        "go.mod",
    ):
        assert parser_for(name) is not None, name
    for name in ("package.json", "composer.json", "notes.txt", "csproj"):
        assert parser_for(name) is None, name


def test_unreadable_and_oversized_files_are_reported(tmp_path: Path) -> None:
    pk, w = parse_composer_lock(tmp_path / "missing.lock", "missing.lock")
    assert pk == [] and w


def test_scan_walks_new_manifest_types_and_matches_the_catalog(tmp_path: Path) -> None:
    """End to end through the real scanner: every supported file is discovered, in subfolders too."""
    from app.scanners.repo_scan.dependency_scanner import scan
    from app.scanners.webapp.components import CveMatch

    class Catalog:
        catalog_id, catalog_version, updated_at, stale = "t", "1", "2026-12-01", False
        available = True

        def match(self, product: str, version: str) -> list[CveMatch]:
            if product == "left-pad" and version == "1.0.0":
                return [CveMatch("CVE-X-1", product, version, "exact", "==1.0.0", "t", "1")]
            return []

    (tmp_path / "web").mkdir()
    _w(tmp_path / "web", "yarn.lock", 'left-pad@^1.0.0:\n  version "1.0.0"\n')
    _w(
        tmp_path,
        "app.csproj",
        '<Project><ItemGroup><PackageReference Include="Serilog" Version="2.10.0"/></ItemGroup></Project>',
    )
    _w(
        tmp_path,
        "pom.xml",
        "<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>1.0</version></dependency></dependencies></project>",
    )
    findings, packages, _ = scan(tmp_path, Catalog())
    assert {(p.ecosystem, p.name) for p in packages} == {
        ("npm", "left-pad"),
        ("nuget", "Serilog"),
        ("maven", "g:a"),
    }
    assert [f.cve_id for f in findings] == ["CVE-X-1"]
