"""Software bill of materials: package inventory from the manifests the dependency scanner already parses, with
CycloneDX 1.5 and SPDX 2.3 JSON export.

What this is and is not:
  * The inventory does NOT need an advisory catalog. A scan with no catalog still lists every exactly-pinned
    package that a supported manifest/lockfile declares (the same parsers as the dependency engine).
  * Versions come from manifests only. Unpinned ranges, BOM/parent-managed versions and unsupported manifests are
    not listed (only some parsers warn about them). There is no image/binary/installed-package inspection.
  * Licences are whatever the manifest declares (today only npm lockfile entries carry one). A declared value is
    exported as an SPDX id/expression only when every token is in the bundled list of common SPDX ids; anything
    else is exported as a free-text name (CycloneDX) or NOASSERTION with a comment (SPDX). Nothing is guessed from
    licence texts and no policy verdict ("forbidden") is made.
  * The dependency relationship (direct vs transitive) is not known, so no dependency graph is emitted.
  * Advisories are exported in CycloneDX only (`vulnerabilities`), from the dependency engine's findings.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

TOOL_NAME = "Kavach CodeGuard"
_NO_CATALOG = "sbom-inventory: advisory matching not requested"

# Common SPDX licence identifiers (not the full list): anything outside it is exported as free text.
SPDX_IDS = frozenset("""0BSD AAL AFL-3.0 AGPL-1.0-only AGPL-3.0-only AGPL-3.0-or-later Apache-1.1 Apache-2.0 Artistic-2.0 BSD-1-Clause
BSD-2-Clause BSD-2-Clause-Patent BSD-3-Clause BSD-3-Clause-Clear BSD-4-Clause BSL-1.0 CC-BY-3.0 CC-BY-4.0 CC-BY-SA-4.0 CC0-1.0
CDDL-1.0 CPL-1.0 ECL-2.0 EPL-1.0 EPL-2.0 EUPL-1.1 EUPL-1.2 GPL-2.0-only GPL-2.0-or-later GPL-3.0-only GPL-3.0-or-later
ISC LGPL-2.0-only LGPL-2.1-only LGPL-2.1-or-later LGPL-3.0-only LGPL-3.0-or-later MIT MIT-0 MPL-1.1 MPL-2.0 MS-PL MS-RL
NCSA OFL-1.1 OpenSSL PostgreSQL PSF-2.0 Python-2.0 Unicode-DFS-2016 Unlicense UPL-1.0 W3C WTFPL Zlib ZPL-2.1 BlueOak-1.0.0
Artistic-1.0 CC-BY-NC-4.0 CC-BY-ND-4.0 GPL-1.0-only Sleepycat""".split())
_EXPR_TOKEN = re.compile(r"\(|\)|[A-Za-z0-9.\-+]+")
_OPERATORS = {"AND", "OR", "WITH"}


class _NoCatalog:
    available = False
    reason = _NO_CATALOG


@dataclass
class Component:
    ecosystem: str
    name: str
    version: str
    purl: str
    licenses: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {"ecosystem": self.ecosystem, "name": self.name, "version": self.version, "purl": self.purl,
                "licenses": self.licenses, "sources": self.sources}


@dataclass
class Sbom:
    components: list[Component]
    warnings: list[str]

    def summary(self) -> dict[str, Any]:
        eco: dict[str, int] = {}
        lic: dict[str, int] = {}
        undeclared = 0
        for c in self.components:
            eco[c.ecosystem] = eco.get(c.ecosystem, 0) + 1
            if not c.licenses:
                undeclared += 1
            for lc in c.licenses:
                lic[lc] = lic.get(lc, 0) + 1
        return {"components": len(self.components), "by_ecosystem": eco, "licenses": dict(sorted(lic.items(), key=lambda kv: -kv[1])),
                "license_undeclared": undeclared,
                "manifests": len({s for c in self.components for s in c.sources})}


def _q(s: str) -> str:
    return quote(s, safe="")


def purl(ecosystem: str, name: str, version: str) -> str:
    """Package URL per the purl spec for the ecosystems the manifest parsers emit."""
    v = _q(version)
    if ecosystem == "npm":
        if name.startswith("@") and "/" in name:
            scope, pkg = name.split("/", 1)
            return f"pkg:npm/{_q(scope)}/{_q(pkg)}@{v}"
        return f"pkg:npm/{_q(name)}@{v}"
    if ecosystem == "pypi":
        return f"pkg:pypi/{_q(re.sub(r'[-_.]+', '-', name).lower())}@{v}"
    if ecosystem == "maven" and ":" in name:
        g, a = name.split(":", 1)
        return f"pkg:maven/{_q(g)}/{_q(a)}@{v}"
    if ecosystem == "go":
        return f"pkg:golang/{'/'.join(_q(p) for p in name.split('/'))}@{v}"
    if ecosystem == "composer" and "/" in name:
        vendor, pkg = name.split("/", 1)
        return f"pkg:composer/{_q(vendor.lower())}/{_q(pkg.lower())}@{v}"
    if ecosystem == "nuget":
        return f"pkg:nuget/{_q(name)}@{v}"
    if ecosystem in ("cargo", "gem", "hex", "pub"):
        return f"pkg:{ecosystem}/{_q(name)}@{v}"
    return f"pkg:generic/{_q(name)}@{v}"


def collect(root: Path, checkpoint: Callable[[], None] = lambda: None, extra: Sequence[Any] = ()) -> Sbom:
    """Inventory of every exactly-pinned package declared by a supported manifest under `root`, de-duplicated by
    (ecosystem, name, version); every manifest that declares a package is kept as one of its sources."""
    from app.scanners.repo_scan.dependency_scanner import scan

    _f, pkgs, warns = scan(root, _NoCatalog(), checkpoint=checkpoint, extra_packages=extra)  # type: ignore[arg-type]
    merged: dict[tuple[str, str, str], Component] = {}
    for p in pkgs:
        key = (p.ecosystem, p.name, p.version)
        c = merged.get(key)
        if c is None:
            c = merged[key] = Component(p.ecosystem, p.name, p.version, purl(p.ecosystem, p.name, p.version))
        if p.license and p.license not in c.licenses:
            c.licenses.append(p.license)
        if p.source_file not in c.sources:
            c.sources.append(p.source_file)
    comps = sorted(merged.values(), key=lambda c: (c.ecosystem, c.name.lower(), c.version))
    for c in comps:
        c.sources.sort()
    return Sbom(comps, [w for w in warns if w != _NO_CATALOG])


# ------------------------------------------------------------------------------------- licences

def is_spdx_expression(text: str) -> bool:
    """True only when every identifier in the expression is a bundled SPDX id and the expression is well-formed
    (balanced, operators between operands). A heuristic gate for export, not a full SPDX parser."""
    tokens = _EXPR_TOKEN.findall(text.strip())
    if not tokens or "".join(tokens) != re.sub(r"\s+", "", text.strip()):
        return False
    depth = 0
    expect_operand = True
    for t in tokens:
        if t == "(":
            if not expect_operand:
                return False
            depth += 1
        elif t == ")":
            if expect_operand or depth == 0:
                return False
            depth -= 1
        elif t.upper() in _OPERATORS:
            if expect_operand:
                return False
            expect_operand = True
        else:
            if not expect_operand:
                return False
            base = t[:-1] if t.endswith("+") else t
            if base not in SPDX_IDS:
                return False
            expect_operand = False
    return depth == 0 and not expect_operand


def _cdx_licenses(c: Component) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for lc in c.licenses:
        if lc in SPDX_IDS:
            out.append({"license": {"id": lc}})
        elif is_spdx_expression(lc):
            out.append({"expression": lc})
        else:
            out.append({"license": {"name": lc[:200]}})
    return out


# ------------------------------------------------------------------------------------- exports

def _now(ts: datetime | None) -> str:
    return (ts or datetime.now(UTC)).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _vulnerability(a: dict[str, Any]) -> dict[str, Any]:
    from app.advisory.cvss import base_score

    severity = str(a.get("severity", "unknown")).lower()
    vector = str(a.get("cvss", ""))
    score = base_score(vector) if vector else None
    if score:
        rating: dict[str, Any] = {"score": score, "severity": severity,
                                  "method": "CVSSv31" if vector.startswith("CVSS:3.1") else "CVSSv3", "vector": vector}
    else:
        rating = {"severity": severity, "method": "other"}
    v: dict[str, Any] = {
        "id": a["id"], "source": {"name": a.get("source") or "Kavach imported advisory catalog"},
        "ratings": [rating], "description": str(a.get("description", ""))[:500], "affects": []}
    props = [{"name": f"kavach:{k}", "value": str(a[k])} for k in ("kev", "epss") if a.get(k)]
    if props:
        v["properties"] = props
    return v


def to_cyclonedx(components: list[Component], advisories: list[dict[str, Any]], *, subject: str, scan_id: str,
                 tool_version: str, created: datetime | None = None) -> dict[str, Any]:
    """CycloneDX 1.5 JSON. `advisories`: dicts with id, package, version, severity, description."""
    refs = {(c.name, c.version): c.purl for c in components}
    vulns: dict[str, dict[str, Any]] = {}
    fixes: dict[str, list[str]] = {}
    for a in advisories:
        ref = refs.get((a.get("package", ""), a.get("version", "")))
        if ref is None:
            continue  # an advisory is only exported against a component that is in the inventory
        v = vulns.get(a["id"])
        if v is None:
            v = vulns[a["id"]] = _vulnerability(a)
        if all(x["ref"] != ref for x in v["affects"]):
            v["affects"].append({"ref": ref})
            if a.get("fixed_versions"):  # one fix per affected component: its own release line
                fixes.setdefault(a["id"], []).append(
                    f"{a.get('package', '')} {a.get('version', '')}: upgrade to {a['fixed_versions']}"
                )
    doc: dict[str, Any] = {
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'kavach-sbom:' + scan_id)}", "version": 1,
        "metadata": {
            "timestamp": _now(created),
            "tools": {"components": [{"type": "application", "name": TOOL_NAME, "version": tool_version}]},
            "component": {"type": "application", "name": subject or "repository", "bom-ref": "kavach-subject"},
            "properties": [{"name": "kavach:scan-id", "value": scan_id},
                           {"name": "kavach:coverage", "value": "exactly-pinned packages from supported manifests only"}],
        },
        "components": [],
    }
    for c in components:
        comp: dict[str, Any] = {"type": "library", "bom-ref": c.purl, "name": c.name, "version": c.version, "purl": c.purl,
                                "properties": [{"name": "kavach:source-file", "value": s} for s in c.sources[:20]]}
        if c.licenses:
            comp["licenses"] = _cdx_licenses(c)
        doc["components"].append(comp)
    for vid, lines in fixes.items():
        vulns[vid]["recommendation"] = "; ".join(lines) + "."
    if vulns:
        doc["vulnerabilities"] = sorted(vulns.values(), key=lambda v: v["id"])
    return doc


def to_spdx(components: list[Component], *, subject: str, scan_id: str, tool_version: str,
            created: datetime | None = None) -> dict[str, Any]:
    """SPDX 2.3 JSON. Advisories are not part of SPDX 2.3 and are omitted; use the CycloneDX export for them."""
    name = subject or "repository"
    doc_uuid = uuid.uuid5(uuid.NAMESPACE_URL, "kavach-sbom:" + scan_id)
    root_id = "SPDXRef-RootRepository"
    pkgs: list[dict[str, Any]] = [{
        "SPDXID": root_id, "name": name, "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION", "copyrightText": "NOASSERTION"}]
    rels: list[dict[str, str]] = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": root_id}]
    for i, c in enumerate(components, 1):
        sid = f"SPDXRef-Package-{i}"
        declared = " AND ".join(f"({lc})" if " " in lc else lc for lc in c.licenses) if c.licenses else ""
        valid = bool(declared) and all(is_spdx_expression(lc) for lc in c.licenses)
        p: dict[str, Any] = {
            "SPDXID": sid, "name": c.name, "versionInfo": c.version, "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION", "licenseDeclared": declared if valid else "NOASSERTION", "copyrightText": "NOASSERTION",
            "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": c.purl}]}
        if declared and not valid:
            p["licenseComments"] = f"Manifest declares '{declared[:200]}', which is not a recognised SPDX expression."
        pkgs.append(p)
        rels.append({"spdxElementId": root_id, "relationshipType": "CONTAINS", "relatedSpdxElement": sid})
    return {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": f"{name}-sbom",
        "documentNamespace": f"https://kavach.invalid/spdx/{quote(name, safe='')}/{doc_uuid}",
        "creationInfo": {"created": _now(created), "creators": [f"Tool: {TOOL_NAME}-{tool_version}"],
                         "comment": "Exactly-pinned packages from supported manifests; no dependency graph, no advisories."},
        "packages": pkgs, "relationships": rels}
