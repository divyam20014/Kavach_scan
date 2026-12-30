"""SBOM inventory and CycloneDX / SPDX export: unit tests for the generators and an end-to-end job + API run
without any advisory catalog (the inventory must not depend on one)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from app.codeguard.intel import sbom
from app.models.common import ScanState
from app.storage.repository import StorageRepository
from tests.test_codeguard_job import make_project_for, run_job

LOCK = {
    "name": "demo", "lockfileVersion": 3,
    "packages": {
        "": {"name": "demo"},
        "node_modules/left-pad": {"version": "1.3.0", "license": "MIT"},
        "node_modules/@scope/thing": {"version": "2.0.1", "license": "(MIT OR Apache-2.0)"},
        "node_modules/odd": {"version": "0.1.0", "license": "Totally Custom License"},
        "node_modules/plain": {"version": "3.0.0"},
    },
}
TS = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)


def make_tree(root: Path) -> None:
    (root / "package-lock.json").write_text(json.dumps(LOCK), encoding="utf-8")
    (root / "requirements.txt").write_text("Flask_Login==0.6.3\nrequests>=2.0\n", encoding="utf-8")
    (root / "sub").mkdir()
    (root / "sub" / "requirements.txt").write_text("Flask_Login==0.6.3\n", encoding="utf-8")


def test_collect_dedupes_lists_sources_and_reports_unpinned(tmp_path: Path) -> None:
    make_tree(tmp_path)
    s = sbom.collect(tmp_path)
    by = {(c.name, c.version): c for c in s.components}
    assert ("left-pad", "1.3.0") in by and ("@scope/thing", "2.0.1") in by
    fl = by[("Flask_Login", "0.6.3")]
    assert sorted(x.replace("\\", "/") for x in fl.sources) == ["requirements.txt", "sub/requirements.txt"]
    assert sum(1 for c in s.components if c.name == "Flask_Login") == 1
    assert not any(c.name == "requests" for c in s.components)            # a range is not a version
    assert not any("advisory matching" in w for w in s.warnings)          # the no-catalog notice is not a warning here
    sm = s.summary()
    assert sm["components"] == len(s.components) and sm["license_undeclared"] >= 1 and sm["licenses"]["MIT"] == 1


def test_purl_forms() -> None:
    assert sbom.purl("npm", "@scope/thing", "2.0.1") == "pkg:npm/%40scope/thing@2.0.1"
    assert sbom.purl("pypi", "Flask_Login", "0.6.3") == "pkg:pypi/flask-login@0.6.3"
    assert sbom.purl("maven", "org.x:lib", "1.0") == "pkg:maven/org.x/lib@1.0"
    assert sbom.purl("go", "github.com/a/b", "v1.2.3") == "pkg:golang/github.com/a/b@v1.2.3"
    assert sbom.purl("nuget", "Newtonsoft.Json", "13.0.1") == "pkg:nuget/Newtonsoft.Json@13.0.1"


def test_spdx_expression_check_is_strict() -> None:
    ok = ["MIT", "Apache-2.0", "(MIT OR Apache-2.0)", "MIT AND ISC", "Apache-2.0+"]
    bad = ["", "Totally Custom License", "MIT OR", "OR MIT", "(MIT", "MIT)", "MIT MIT", "Made-Up-1.0"]
    assert all(sbom.is_spdx_expression(x) for x in ok)
    assert not any(sbom.is_spdx_expression(x) for x in bad)


def comps(tmp_path: Path) -> list[sbom.Component]:
    make_tree(tmp_path)
    return sbom.collect(tmp_path).components


def test_cyclonedx_document_shape_licenses_and_advisories(tmp_path: Path) -> None:
    cs = comps(tmp_path)
    adv = [{"id": "CVE-2024-0001", "package": "left-pad", "version": "1.3.0", "severity": "High", "description": "bad"},
           {"id": "CVE-2024-0002", "package": "not-in-inventory", "version": "9", "severity": "high", "description": "x"}]
    doc = sbom.to_cyclonedx(cs, adv, subject="demo", scan_id="scn_x", tool_version="1.0.0", created=TS)
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.5" and doc["metadata"]["timestamp"] == "2026-12-10T12:00:00Z"
    by = {c["name"]: c for c in doc["components"]}
    assert by["left-pad"]["licenses"] == [{"license": {"id": "MIT"}}]
    assert by["@scope/thing"]["licenses"] == [{"expression": "(MIT OR Apache-2.0)"}]
    assert by["odd"]["licenses"] == [{"license": {"name": "Totally Custom License"}}]   # never coerced to an SPDX id
    assert "licenses" not in by["plain"]                                               # undeclared stays undeclared
    assert all(c["bom-ref"] == c["purl"] for c in doc["components"]) and len({c["bom-ref"] for c in doc["components"]}) == len(doc["components"])
    assert [v["id"] for v in doc["vulnerabilities"]] == ["CVE-2024-0001"]              # no advisory against a package that is not listed
    assert doc["vulnerabilities"][0]["affects"] == [{"ref": by["left-pad"]["purl"]}]
    again = sbom.to_cyclonedx(cs, adv, subject="demo", scan_id="scn_x", tool_version="1.0.0", created=TS)
    assert again == doc                                                                 # deterministic for one scan


def test_spdx_document_shape_and_noassertion(tmp_path: Path) -> None:
    cs = comps(tmp_path)
    doc = sbom.to_spdx(cs, subject="demo", scan_id="scn_x", tool_version="1.0.0", created=TS)
    assert doc["spdxVersion"] == "SPDX-2.3" and doc["dataLicense"] == "CC0-1.0" and doc["documentNamespace"].startswith("https://")
    ids = [p["SPDXID"] for p in doc["packages"]]
    assert len(ids) == len(set(ids)) and all(i.startswith("SPDXRef-") for i in ids)
    by = {p["name"]: p for p in doc["packages"]}
    assert by["left-pad"]["licenseDeclared"] == "MIT"
    assert by["odd"]["licenseDeclared"] == "NOASSERTION" and "Totally Custom License" in by["odd"]["licenseComments"]
    assert by["plain"]["licenseDeclared"] == "NOASSERTION" and "licenseComments" not in by["plain"]
    assert all(p["licenseConcluded"] == "NOASSERTION" for p in doc["packages"])        # no conclusion is ever made
    related = {r["relatedSpdxElement"] for r in doc["relationships"]}
    assert set(ids) <= related | {"SPDXRef-RootRepository"}
    assert "vulnerabilities" not in doc


# ------------------------------------------------------------------------------ end to end

def test_job_writes_inventory_without_catalog_and_api_exports(client: TestClient, repo: StorageRepository, settings: Any, tmp_path: Path) -> None:
    make_tree(tmp_path)
    (tmp_path / "app.py").write_text("print('hi')\n", encoding="utf-8")
    project = make_project_for(repo, tmp_path)
    scan = run_job(repo, settings, project, {"engines": ["sast", "dependencies"]})
    assert scan.state in (ScanState.COMPLETED, ScanState.COMPLETED_WITH_WARNINGS), (scan.errors, scan.warnings)
    base = f"/api/projects/{project.project_id}/scans/{scan.scan_id}/codeguard/sbom"
    inv = client.get(base)
    assert inv.status_code == 200, inv.text
    body = inv.json()
    assert body["total"] >= 5 and body["summary"]["components"] == body["total"] and body["limitations"]
    assert client.get(base + "?ecosystem=npm").json()["total"] == 4
    assert [c["name"] for c in client.get(base + "?q=left").json()["components"]] == ["left-pad"]

    cdx = client.get(base + "/export")
    assert cdx.status_code == 200 and cdx.json()["bomFormat"] == "CycloneDX"
    assert "attachment" in cdx.headers["content-disposition"] and cdx.headers["cache-control"] == "no-store"
    assert "vulnerabilities" not in cdx.json()                                         # no catalog: no advisories claimed
    spdx = client.get(base + "/export?format=spdx")
    assert spdx.status_code == 200 and spdx.json()["spdxVersion"] == "SPDX-2.3"
    assert client.get(base + "/export?format=xml").status_code == 422


def test_sbom_is_scoped_to_its_project_and_can_be_switched_off(client: TestClient, repo: StorageRepository, settings: Any, tmp_path: Path) -> None:
    make_tree(tmp_path)
    p1 = make_project_for(repo, tmp_path)
    s1 = run_job(repo, settings, p1, {"engines": ["sast"], "sbom": False})
    assert client.get(f"/api/projects/{p1.project_id}/scans/{s1.scan_id}/codeguard/sbom").status_code == 404   # not generated, not faked
    other = tmp_path.parent / (tmp_path.name + "_o")
    other.mkdir()
    make_tree(other)
    p2 = make_project_for(repo, other)
    s2 = run_job(repo, settings, p2, {"engines": ["sast"]})
    assert client.get(f"/api/projects/{p2.project_id}/scans/{s2.scan_id}/codeguard/sbom").status_code == 200
    assert client.get(f"/api/projects/{p1.project_id}/scans/{s2.scan_id}/codeguard/sbom").status_code == 404   # another project's scan id
    assert client.get(f"/api/projects/{p1.project_id}/scans/{s2.scan_id}/codeguard/sbom/export").status_code == 404


def test_cyclonedx_carries_rating_fix_and_kev_for_snapshot_advisories(tmp_path: Path) -> None:
    cs = comps(tmp_path)
    adv = [{"id": "CVE-2024-0001", "package": "left-pad", "version": "1.3.0", "severity": "high",
            "description": "bad", "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "fixed_versions": "1.3.1, 2.0.0", "kev": "true", "epss": "0.4200",
            "source": "Kavach advisory snapshot 2026.12.30"}]
    doc = sbom.to_cyclonedx(cs, adv, subject="demo", scan_id="scn_x", tool_version="1.0.0", created=TS)
    (v,) = doc["vulnerabilities"]
    assert v["source"] == {"name": "Kavach advisory snapshot 2026.12.30"}
    assert v["ratings"] == [{"score": 7.5, "severity": "high", "method": "CVSSv31",
                             "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}]
    assert "1.3.1, 2.0.0" in v["recommendation"]
    props = {p["name"]: p["value"] for p in v["properties"]}
    assert props == {"kavach:kev": "true", "kavach:epss": "0.4200"}


def test_cyclonedx_legacy_advisory_output_is_unchanged(tmp_path: Path) -> None:
    cs = comps(tmp_path)
    adv = [{"id": "CVE-2024-0001", "package": "left-pad", "version": "1.3.0", "severity": "High", "description": "bad"}]
    (v,) = sbom.to_cyclonedx(cs, adv, subject="d", scan_id="s", tool_version="1", created=TS)["vulnerabilities"]
    assert v["source"] == {"name": "Kavach imported advisory catalog"}
    assert v["ratings"] == [{"severity": "high", "method": "other"}]
    assert "recommendation" not in v and "properties" not in v
