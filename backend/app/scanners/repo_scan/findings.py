"""Turn parsed secrets/SAST/dependency-CVE results into canonical findings: one writer,
dedup by a locally-computed fingerprint, re-observe on a second scan, for three custom,
pure-Python engines.

No `Asset` records are created here: a file path or a package name/version is not a
network-reachable asset the way a URL is, and this project's `Asset` model is URL/host-
shaped (`app/models/asset.py`).
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Iterator
from typing import Any

from app.core.redaction import redact_text
from app.models.common import Confidence, Severity, new_id
from app.models.finding import DedupEvent, Finding, FindingSource, StandardMapping
from app.scanners.repo_scan.dependency_scanner import DependencyFinding
from app.scanners.repo_scan.sast_scanner import SastFinding
from app.scanners.repo_scan.secrets_scanner import SecretFinding
from app.standards.cwe import CWE_CATALOG_VERSION, cwe_title
from app.storage.repository import StorageRepository

log = logging.getLogger("app.scanners.repo_scan")
PAGE = 200
MAX_EXISTING = 20_000

#: provenance labels in place of an external tool name/version -- there is none.
SECRETS_ENGINE = "built-in secret scanner"
SAST_ENGINE = "built-in SAST/IaC scanner"
DEPENDENCIES_ENGINE = "built-in dependency scanner"


def _iter_findings(repo: StorageRepository, project_id: str) -> Iterator[Finding]:
    offset = 0
    while offset < MAX_EXISTING:
        page = repo.list_findings(project_id, offset=offset, limit=PAGE)
        yield from page.items
        offset += PAGE
        if offset >= page.total:
            return


def _advisory_url(advisory_id: str) -> str:
    """A link to read about an advisory id. Only a string: nothing here fetches it."""
    if advisory_id.startswith("GHSA-"):
        return f"https://github.com/advisories/{advisory_id}"
    if advisory_id.startswith("CVE-"):
        return f"https://nvd.nist.gov/vuln/detail/{advisory_id}"
    return f"https://osv.dev/vulnerability/{advisory_id}"


def _cwe_mappings(cwe_ids: list[int], rationale: str) -> list[StandardMapping]:
    mappings: list[StandardMapping] = []
    for cwe_id in cwe_ids:
        title = cwe_title(cwe_id)
        if title:
            mappings.append(
                StandardMapping(
                    catalog="cwe",
                    catalog_version=CWE_CATALOG_VERSION,
                    entry_id=f"CWE-{cwe_id}",
                    title=title,
                    rationale=rationale,
                    confidence=Confidence.PROBABLE,
                )
            )
    return mappings


class RepoScanFindingWriter:
    def __init__(
        self,
        repo: StorageRepository,
        project_id: str,
        scan_id: str,
    ) -> None:
        self.repo = repo
        self.project_id = project_id
        self.scan_id = scan_id
        self._existing = {
            f.fingerprint: f.finding_id for f in _iter_findings(repo, project_id) if f.fingerprint
        }
        self.created: list[str] = []
        self.reobserved: list[str] = []

    def _write(
        self,
        *,
        fp: str,
        source: FindingSource,
        title: str,
        summary: str,
        technical_detail: str,
        category: str,
        component: str,
        severity: Severity,
        confidence: Confidence,
        cwe_ids: list[int],
        mappings: list[StandardMapping],
        references: list[str],
        rule_id: str,
        remediation: str = "",
        refresh: bool = False,
    ) -> str:
        existing_id = self._existing.get(fp)
        if existing_id is not None:

            def apply(current: Finding) -> Finding:
                update: dict[str, Any] = {
                    "sources": (current.sources + [source])[-200:],
                    "dedup_history": (
                        current.dedup_history
                        + [DedupEvent(action="reobserved", note=f"scan {self.scan_id}")]
                    )[-500:],
                    "scan_id": self.scan_id,
                }
                if refresh:  # advisory data can change between scans: keep the record current
                    update.update(
                        title=title[:200] or rule_id,
                        summary=redact_text(summary, max_chars=2000),
                        technical_detail=redact_text(technical_detail, max_chars=19_000),
                        severity=severity,
                        confidence=confidence,
                        cwe_ids=cwe_ids,
                        mappings=mappings,
                        remediation=redact_text(remediation, max_chars=4000),
                        references=[r for r in references if r.startswith(("http://", "https://"))][
                            :50
                        ],
                    )
                return current.model_copy(update=update)

            try:
                self.repo.update_finding(self.project_id, existing_id, apply)
                self.reobserved.append(existing_id)
                return existing_id
            except Exception:  # noqa: BLE001 - deleted meanwhile: fall through and create
                log.debug("finding %s vanished; creating a new one", existing_id)
        finding_id = new_id("finding")
        finding = Finding(
            finding_id=finding_id,
            project_id=self.project_id,
            scan_id=self.scan_id,
            fingerprint=fp,
            title=title[:200] or rule_id,
            summary=redact_text(summary, max_chars=2000),
            technical_detail=redact_text(technical_detail, max_chars=19_000),
            category=category,
            component=component[:200],
            severity=severity,
            confidence=confidence,
            cwe_ids=cwe_ids,
            mappings=mappings,
            remediation=redact_text(remediation, max_chars=4000),
            references=[r for r in references if r.startswith(("http://", "https://"))][:50],
            rule_id=rule_id[:200],
            sources=[source],
        )
        self.repo.create_finding(finding)
        self.created.append(finding_id)
        return finding_id

    def write_secret(self, f: SecretFinding) -> str:
        raw = f"{self.project_id}|secret-{f.fingerprint_key}"
        fp = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        source = FindingSource(
            tool=SECRETS_ENGINE,
            tool_version="",
            rule_id=f.rule_id,
            scan_id=self.scan_id,
        )
        return self._write(
            fp=fp,
            source=source,
            title=f"Potential secret: {f.description}",
            summary=f.description,
            # Deliberately never includes the matched secret text itself -- `SecretFinding`
            # has no field for it at all, only a redacted excerpt.
            technical_detail=(
                f"{f.description}\n\nLocation: {f.path}:{f.start_line}\n"
                f"Matched excerpt (redacted): {f.redacted_excerpt}"
            ),
            category="repo_scan_secrets",
            component=f"{f.path}:{f.start_line}",
            severity=f.severity,
            confidence=f.confidence,
            cwe_ids=[798],
            mappings=_cwe_mappings([798], "Hardcoded credential detected by pattern match"),
            references=[],
            rule_id=f.rule_id,
        )

    def write_sast(self, f: SastFinding) -> str:
        raw = f"{self.project_id}|sast-{f.fingerprint_key}"
        fp = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        source = FindingSource(
            tool=SAST_ENGINE,
            tool_version="",
            rule_id=f.rule_id,
            scan_id=self.scan_id,
        )
        location = f"{f.path}" + (f":{f.start_line}" if f.start_line else "")
        return self._write(
            fp=fp,
            source=source,
            title=f.title,
            summary=f.message,
            technical_detail=f"{f.message}\n\nLocation: {location}",
            category="repo_scan_sast",
            component=location[:200],
            severity=f.severity,
            confidence=f.confidence,
            cwe_ids=f.cwe_ids,
            mappings=_cwe_mappings(f.cwe_ids, "Weakness category mapped by the built-in rule"),
            references=[],
            rule_id=f.rule_id,
            remediation=f.remediation,
        )

    def write_dependency_cve(self, f: DependencyFinding) -> str:
        if f.from_snapshot:
            return self._write_snapshot_dependency(f)
        raw = f"{self.project_id}|dependency-{f.fingerprint_key}"
        fp = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        source = FindingSource(
            tool=DEPENDENCIES_ENGINE,
            tool_version="",
            rule_id=f.cve_id,
            scan_id=self.scan_id,
        )
        return self._write(
            fp=fp,
            source=source,
            title=f"{f.cve_id}: {f.pkg_name} {f.pkg_version}",
            summary=(
                f"{f.cve_id} listed for {f.pkg_name} {f.affected_range} ({f.match_kind} "
                f"match, catalog {f.catalog_id} {f.catalog_version}, imported "
                f"{f.catalog_date})"
            ),
            technical_detail=(
                f"Package: {f.pkg_name} {f.pkg_version} ({f.ecosystem})\nFile: "
                f"{f.source_file}\nAffected range: {f.affected_range}\nCatalog: "
                f"{f.catalog_id} {f.catalog_version} (imported {f.catalog_date})"
            ),
            category="repo_scan_dependency",
            component=f"{f.pkg_name}@{f.pkg_version}",
            severity=f.severity,
            confidence=f.confidence,
            cwe_ids=[],
            mappings=[],
            references=list(f.references),
            rule_id=f.cve_id,
        )

    def _write_snapshot_dependency(self, f: DependencyFinding) -> str:
        raw = f"{self.project_id}|dependency-{f.fingerprint_key}"
        fp = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        source = FindingSource(
            tool=DEPENDENCIES_ENGINE, tool_version="", rule_id=f.cve_id, scan_id=self.scan_id
        )
        ids = ", ".join([f.advisory_id, *f.aliases])
        summary = " ".join(
            part
            for part in (
                f"{ids}: {f.summary or 'known vulnerability'}.",
                f"{f.pkg_name} {f.pkg_version} is affected ({f.fix_text}).",
                f.exploit_notes,
                f"Advisory snapshot {f.catalog_version}, built {f.catalog_date}.",
            )
            if part
        )
        return self._write(
            fp=fp,
            source=source,
            title=f"{f.cve_id}: {f.pkg_name} {f.pkg_version}",
            summary=summary,
            technical_detail=(
                f"Package: {f.pkg_name} {f.pkg_version} ({f.ecosystem})\nFile: {f.source_file}\n"
                f"Advisory: {ids}\nCVSS: {f.cvss or 'not provided'}\nFix: {f.fix_text}\n"
                f"Snapshot: {f.catalog_version} (built {f.catalog_date})"
            ),
            category="repo_scan_dependency",
            component=f"{f.pkg_name}@{f.pkg_version}",
            severity=f.severity,
            confidence=f.confidence,
            cwe_ids=f.cwe_numbers,
            mappings=_cwe_mappings(f.cwe_numbers, "Weakness category named by the advisory"),
            references=[_advisory_url(i) for i in (f.advisory_id, *f.aliases)],
            rule_id=f.cve_id,
            remediation=(
                f"Upgrade {f.pkg_name} to {', '.join(f.fixed_versions)} or later "
                "in its release line."
                if f.fixed_versions
                else ""
            ),
            refresh=True,
        )
