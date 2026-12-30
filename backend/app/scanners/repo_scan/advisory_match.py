"""Match manifest packages against the installed advisory snapshot.

A package is either checked (and then has zero or more hits) or reported as *unchecked* with a
reason (unsupported ecosystem, no version comparator, a version the ecosystem rejects such as
`file:../x`). Unchecked is never reported as clean and never matched on a guess.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from app.advisory.snapshot import SnapshotError
from app.advisory.store import AdvisoryMatch, AdvisoryStore
from app.advisory.versions import COMPARATORS, VersionError, compare
from app.scanners.repo_scan.manifest_parsers import ManifestPackage

OSV_ECOSYSTEM: dict[str, str] = {
    "pypi": "PyPI",
    "npm": "npm",
    "go": "Go",
    "composer": "Packagist",
    "maven": "Maven",
    "nuget": "NuGet",
    "cargo": "crates.io",
    "gem": "RubyGems",
    "hex": "Hex",
    "pub": "Pub",
}
_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "": 0}


@dataclass(frozen=True)
class SnapshotHit:
    advisory_id: str
    aliases: tuple[str, ...]
    summary: str
    severity: str  # critical|high|medium|low|""
    cvss: str
    cwe_ids: tuple[str, ...]
    fixed_versions: tuple[str, ...]
    epss: float | None
    kev: bool
    package: str
    version: str
    ecosystem: str  # the manifest's own ecosystem name
    source_file: str


@dataclass
class MatchResult:
    hits: list[SnapshotHit] = field(default_factory=list)
    unchecked: dict[str, list[str]] = field(default_factory=dict)
    packages_checked: int = 0
    truncated: bool = False
    snapshot_missing: bool = False
    warnings: list[str] = field(default_factory=list)


def _group(matches: list[AdvisoryMatch]) -> list[list[AdvisoryMatch]]:
    """Advisories that share an id or alias are the same vulnerability (union-find)."""
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for m in matches:
        for other in m.aliases:
            parent[find(other)] = find(m.advisory_id)
    groups: dict[str, list[AdvisoryMatch]] = {}
    for m in matches:
        groups.setdefault(find(m.advisory_id), []).append(m)
    return list(groups.values())


def _merge(group: list[AdvisoryMatch], package: ManifestPackage) -> SnapshotHit:
    ids = sorted({m.advisory_id for m in group})
    primary = next((i for i in ids if i.startswith("GHSA-")), ids[0])
    lead = next(m for m in group if m.advisory_id == primary)
    aliases = sorted({a for m in group for a in (m.advisory_id, *m.aliases)} - {primary})
    fixed: list[str] = []
    for m in group:
        fixed.extend(v for v in m.fixed_versions if v not in fixed)
    epss = [m.epss for m in group if m.epss is not None]
    return SnapshotHit(
        advisory_id=primary,
        aliases=tuple(aliases),
        summary=lead.summary or next((m.summary for m in group if m.summary), ""),
        severity=max((m.severity for m in group), key=lambda s: _RANK.get(s, 0)),
        cvss=next((m.cvss for m in [lead, *group] if m.cvss), ""),
        cwe_ids=tuple(sorted({c for m in group for c in m.cwe})),
        fixed_versions=tuple(fixed),
        epss=max(epss) if epss else None,
        kev=any(m.kev for m in group),
        package=package.name,
        version=package.version,
        ecosystem=package.ecosystem,
        source_file=package.source_file,
    )


def _why_unchecked(package: ManifestPackage) -> str | None:
    osv = OSV_ECOSYSTEM.get(package.ecosystem)
    if osv is None:
        return f"ecosystem '{package.ecosystem}' is not supported"
    if osv.lower() not in COMPARATORS:
        return f"no version comparison exists for {osv} yet"
    try:
        compare(osv, package.version, package.version)
    except VersionError:
        return f"the version is not a valid {osv} version"
    return None


def match_packages(
    packages: Sequence[ManifestPackage],
    store: AdvisoryStore,
    *,
    checkpoint: Callable[[], None] | None = None,
    max_hits: int = 5000,
) -> MatchResult:
    result = MatchResult()
    if not store.status().installed:
        result.snapshot_missing = True
        return result
    started = store.status()
    cache: dict[tuple[str, str, str], tuple[list[list[AdvisoryMatch]], bool] | None] = {}
    unchecked: dict[str, set[str]] = {}
    checked: set[tuple[str, str, str]] = set()
    seen: set[tuple[str, str, str, str]] = set()
    hits: list[SnapshotHit] = []
    for package in packages:
        if checkpoint is not None:
            checkpoint()
        once = (package.ecosystem, package.name, package.version, package.source_file)
        if once in seen:
            continue  # a lockfile can list one package several times (platform variants)
        seen.add(once)
        label = f"{package.name}@{package.version}"
        reason = _why_unchecked(package)
        if reason is not None and not reason.startswith("the version"):
            unchecked.setdefault(reason, set()).add(label)
            continue
        key = (package.ecosystem, package.name, package.version)
        if key not in cache:
            try:
                looked = store.lookup_checked(
                    OSV_ECOSYSTEM[package.ecosystem], package.name, package.version
                )
            except SnapshotError:
                cache[key] = None
            else:
                cache[key] = (
                    None if looked.matches is None else (_group(looked.matches), looked.unknown > 0)
                )
        looked_up = cache[key]
        if looked_up is None:
            unchecked.setdefault(
                "the advisory snapshot became unavailable during the scan", set()
            ).add(label)
            continue
        groups, partial = looked_up
        if reason is not None:  # invalid version: only an exact `versions` listing can match it
            if not groups:
                unchecked.setdefault(reason, set()).add(label)
                continue
        elif partial:
            unchecked.setdefault(
                "some advisories for it could not be compared with this version", set()
            ).add(label)
        checked.add(key)
        hits.extend(_merge(g, package) for g in groups)
    hits.sort(key=lambda h: (-_RANK.get(h.severity, 0), h.advisory_id, h.package, h.source_file))
    if len(hits) > max_hits:
        hits, result.truncated = hits[:max_hits], True
    result.hits = hits
    finished = store.status()
    if not finished.installed and started.installed:
        result.warnings.append("The advisory snapshot was removed during the scan.")
    elif (finished.snapshot_version, finished.built_at) != (
        started.snapshot_version,
        started.built_at,
    ):
        result.warnings.append(
            "The advisory snapshot changed during the scan; results may mix two snapshots. "
            "Run the scan again."
        )
    result.unchecked = {reason: sorted(labels) for reason, labels in sorted(unchecked.items())}
    result.packages_checked = len(checked)
    return result
