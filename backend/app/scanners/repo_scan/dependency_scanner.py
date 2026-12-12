"""Custom dependency scanner (replaces Trivy's `vuln` scanner and its package-inventory/
SBOM step): walks a repository for known manifest/lockfiles (`manifest_parsers.py`) and
matches every exactly-pinned package against the locally imported CVE catalog
(`app.cve.matcher.StoredCveCatalog`, the same catalog/matcher the web application scanner
already uses for component CVE matching).

No subprocess, no external binary, no network access, no bundled or automatically
downloaded vulnerability database. Coverage is honestly bounded by whatever catalog the
operator has imported -- the same limitation the web scanner's own CVE matching already
discloses (see `RepoScanProfile.LIMITATIONS`).

License reporting (software bill of materials only) is limited to whatever a manifest
itself declares (e.g. an npm `package-lock.json` entry's own `license` field); there is no
license-text classifier, so an unclassified package is never reported with a guessed
license or flagged as "forbidden"/"restricted" -- a capability this project does not
attempt to replicate (see the module docstring in the code this replaces,
`trivy_adapter.py`, now removed).
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from app.models.common import Confidence, Severity
from app.scanners.repo_scan.manifest_parsers import MANIFEST_PARSERS, ManifestPackage, ParseResult
from app.scanners.repo_scan.manifest_parsers_ext import (
    parse_composer_lock,
    parse_csproj,
    parse_gradle,
    parse_nuget_lock,
    parse_pnpm_lock,
    parse_pom_xml,
    parse_yarn_lock,
)
from app.scanners.webapp.components import CveCatalog

MAX_FILES_SCANNED = 5_000

ALL_PARSERS: dict[str, Callable[[Path, str], ParseResult]] = {
    **MANIFEST_PARSERS,
    "yarn.lock": parse_yarn_lock,
    "pnpm-lock.yaml": parse_pnpm_lock,
    "composer.lock": parse_composer_lock,
    "pom.xml": parse_pom_xml,
    "build.gradle": parse_gradle,
    "build.gradle.kts": parse_gradle,
    "packages.lock.json": parse_nuget_lock,
}
SUFFIX_PARSERS: dict[str, Callable[[Path, str], ParseResult]] = {".csproj": parse_csproj}


def parser_for(name: str) -> Callable[[Path, str], ParseResult] | None:
    """The parser for a manifest file name, or None when the file is not a supported manifest."""
    if name in ALL_PARSERS:
        return ALL_PARSERS[name]
    for suffix, fn in SUFFIX_PARSERS.items():
        if name.endswith(suffix):
            return fn
    return None
MAX_FINDINGS = 5_000
SKIP_DIR_NAMES = frozenset(
    {
        ".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".tox",
        ".mypy_cache", ".pytest_cache", "vendor",
    }
)


class DependencyScanError(ValueError):
    """The repository could not be walked at all; nothing may be claimed from this scan."""


@dataclass(frozen=True)
class DependencyFinding:
    cve_id: str
    pkg_name: str
    pkg_version: str
    ecosystem: str
    source_file: str
    affected_range: str
    match_kind: str  # "exact" | "range"
    catalog_id: str
    catalog_version: str
    catalog_date: str
    references: tuple[str, ...] = field(default_factory=tuple)

    @property
    def severity(self) -> Severity:
        # This app never invents a severity from a bare CVE ID without a real CVSS
        # vector/score (MASTER_SPEC Module 9.8) -- the same posture the web scanner's own
        # CVE matching (WEB-COMP-002) already takes for the identical catalog format.
        return Severity.INFORMATIONAL

    @property
    def confidence(self) -> Confidence:
        # An exact-pinned version match is still only "probable" -- a passive version
        # match is never "confirmed" (no exploitation was verified). A range match stays
        # at "needs review".
        return Confidence.PROBABLE if self.match_kind == "exact" else Confidence.NEEDS_REVIEW

    @property
    def fingerprint_key(self) -> str:
        return f"{self.cve_id}|{self.pkg_name}|{self.pkg_version}|{self.source_file}"


def _iter_manifest_files(repo_path: Path, max_files: int) -> Iterator[Path]:
    count = 0
    for dirpath, dirnames, filenames in os.walk(repo_path):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIR_NAMES]
        for name in sorted(filenames):
            if parser_for(name) is not None:
                if count >= max_files:
                    return
                count += 1
                yield Path(dirpath) / name


def scan(
    repo_path: Path,
    catalog: CveCatalog,
    *,
    max_files: int = MAX_FILES_SCANNED,
    checkpoint: Callable[[], None] | None = None,
    extra_packages: Sequence[ManifestPackage] = (),
) -> tuple[list[DependencyFinding], list[ManifestPackage], list[str]]:
    """Returns (cve_findings, packages, warnings). `packages` is the full inventory
    (software bill of materials) regardless of whether any CVE matched; the caller decides
    whether to persist it as `sbom.json` (see `RepoScanProfile.generate_sbom`)."""
    if not repo_path.is_dir():
        raise DependencyScanError(f"{repo_path} is not a directory")
    packages: list[ManifestPackage] = []
    warnings: list[str] = []
    for path in _iter_manifest_files(repo_path, max_files):
        if checkpoint is not None:
            checkpoint()
        try:
            rel = str(path.relative_to(repo_path))
        except ValueError:
            continue
        parser = parser_for(path.name)
        if parser is None:
            continue
        found, parse_warnings = parser(path, rel)
        packages.extend(found)
        warnings.extend(parse_warnings)

    packages.extend(extra_packages)  # libraries copied into a static folder, identified by banner
    findings: list[DependencyFinding] = []
    if catalog.available:
        for pkg in packages:
            if checkpoint is not None:
                checkpoint()
            for match in catalog.match(pkg.name, pkg.version):
                findings.append(
                    DependencyFinding(
                        cve_id=match.cve_id,
                        pkg_name=pkg.name,
                        pkg_version=pkg.version,
                        ecosystem=pkg.ecosystem,
                        source_file=pkg.source_file,
                        affected_range=match.affected_range,
                        match_kind=match.match,
                        catalog_id=match.catalog_id,
                        catalog_version=match.catalog_version,
                        catalog_date=match.catalog_date,
                        references=tuple(match.references),
                    )
                )
                if len(findings) >= MAX_FINDINGS:
                    warnings.append(f"finding limit ({MAX_FINDINGS}) reached; scan stopped early")
                    return findings, packages, warnings
    else:
        warnings.append(
            getattr(
                catalog,
                "reason",
                "No local CVE catalog has been imported; dependency CVE matching was not "
                "performed.",
            )
        )
    return findings, packages, warnings


__all__ = ["DependencyFinding", "DependencyScanError", "scan"]
