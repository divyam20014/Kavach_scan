"""Turn the custom dependency scanner's results into canonical findings for a container
image. Mirrors `app/scanners/repo_scan/findings.py`'s own shape (one writer, dedup by a
locally-computed fingerprint, re-observe on a second scan), but namespaced separately
(`container_image-dependency-...` fingerprints, `container_image_dependency` category) so
a package/CVE found in a project's repository and the same package/CVE found in its built
image are never silently merged into one finding across two different scan modules -- the
image reference itself is embedded in the dedup key alongside the usual package/CVE/file
components.

No `Asset` records are created here (same reasoning as `RepoScanFindingWriter`): a package
name/version is not a network-reachable asset the way a URL is.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Iterator

from app.core.redaction import redact_text
from app.models.common import new_id
from app.models.finding import DedupEvent, Finding, FindingSource
from app.scanners.repo_scan.dependency_scanner import DependencyFinding
from app.storage.repository import StorageRepository

log = logging.getLogger("app.scanners.container_image")
PAGE = 200
MAX_EXISTING = 20_000

DEPENDENCIES_ENGINE = "built-in dependency scanner"


def _iter_findings(repo: StorageRepository, project_id: str) -> Iterator[Finding]:
    offset = 0
    while offset < MAX_EXISTING:
        page = repo.list_findings(project_id, offset=offset, limit=PAGE)
        yield from page.items
        offset += PAGE
        if offset >= page.total:
            return


class ContainerImageFindingWriter:
    def __init__(self, repo: StorageRepository, project_id: str, scan_id: str) -> None:
        self.repo = repo
        self.project_id = project_id
        self.scan_id = scan_id
        self._existing = {
            f.fingerprint: f.finding_id for f in _iter_findings(repo, project_id) if f.fingerprint
        }
        self.created: list[str] = []
        self.reobserved: list[str] = []

    def write_dependency_cve(self, f: DependencyFinding, *, image: str) -> str:
        raw = f"{self.project_id}|container_image-dependency-{image}-{f.fingerprint_key}"
        fp = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        source = FindingSource(
            tool=DEPENDENCIES_ENGINE,
            tool_version="",
            rule_id=f.cve_id,
            scan_id=self.scan_id,
        )
        existing_id = self._existing.get(fp)
        if existing_id is not None:

            def apply(current: Finding) -> Finding:
                return current.model_copy(
                    update={
                        "sources": (current.sources + [source])[-200:],
                        "dedup_history": (
                            current.dedup_history
                            + [DedupEvent(action="reobserved", note=f"scan {self.scan_id}")]
                        )[-500:],
                        "scan_id": self.scan_id,
                    }
                )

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
            title=f"{f.cve_id}: {f.pkg_name} {f.pkg_version}"[:200],
            summary=redact_text(
                f"{f.cve_id} listed for {f.pkg_name} {f.affected_range} ({f.match_kind} "
                f"match) in image {image}",
                max_chars=2000,
            ),
            technical_detail=redact_text(
                f"Image: {image}\nPackage: {f.pkg_name} {f.pkg_version} ({f.ecosystem})\n"
                f"File: {f.source_file}\nAffected range: {f.affected_range}\nCatalog: "
                f"{f.catalog_id} {f.catalog_version} (imported {f.catalog_date})",
                max_chars=19_000,
            ),
            category="container_image_dependency",
            component=f"{f.pkg_name}@{f.pkg_version}"[:200],
            severity=f.severity,
            confidence=f.confidence,
            cwe_ids=[],
            mappings=[],
            references=list(f.references)[:50],
            rule_id=f.cve_id[:200],
            sources=[source],
        )
        self.repo.create_finding(finding)
        self.created.append(finding_id)
        return finding_id
