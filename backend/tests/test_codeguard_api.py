"""CodeGuard HTTP API: catalog, rules, lab, safe rule tester, comparison + isolation."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.codeguard.runner import CodeGuardRunner
from app.core.settings import RuntimeSettings
from app.storage.repository import StorageRepository
from tests.test_codeguard_job import APP, make_project_for, run_job


def test_engine_catalog_reports_versions_and_limitations(client: TestClient) -> None:
    body = client.get("/api/codeguard/engines").json()
    assert body["engine_version"] and body["rule_catalog"] and body["rule_count"] >= 30
    assert {e["name"] for e in body["engines"]} >= {"injection", "authorization", "secrets", "git_history"}
    assert body["limitations"]


def test_rule_listing_filters_and_detail(client: TestClient) -> None:
    allr = client.get("/api/codeguard/rules").json()
    assert allr["total"] == len(allr["items"]) >= 30
    crypto = client.get("/api/codeguard/rules", params={"category": "cryptography"}).json()
    assert crypto["total"] and all(r["category"] == "cryptography" for r in crypto["items"])
    assert client.get("/api/codeguard/rules", params={"q": "jwt"}).json()["total"] >= 1
    detail = client.get("/api/codeguard/rules/CG-TLS-001").json()
    assert detail["fixture_cases"] and detail["detection"]["call"] and detail["cwe"] == ["CWE-295"]
    assert client.get("/api/codeguard/rules/CG-NOPE-999").status_code == 404


def test_rule_lab_all_rules_pass(client: TestClient) -> None:
    body = client.post("/api/codeguard/rules/lab", json={}).json()
    assert body["passed"] is True and body["failed"] == [] and body["total"] >= 30
    one = client.post("/api/codeguard/rules/lab", json={"rule_id": "CG-AUTH-001"}).json()
    assert one["total"] == 1 and one["passed"]


def test_adhoc_rule_tester_matches_without_saving(client: TestClient) -> None:
    resp = client.post("/api/codeguard/rules/test", json={
        "rule": {"kind": "regex", "pattern": r"\bdebug_token\s*=\s*['\"]", "severity": "low"},
        "filename": "a.py", "code": "debug_token = 'abc'\nx = 1\n"})
    body = resp.json()
    assert resp.status_code == 200 and [m["line"] for m in body["matches"]] == [1]
    assert "not saved" in body["note"]
    assert client.get("/api/codeguard/rules", params={"q": "debug_token"}).json()["total"] == 0


def test_adhoc_rule_tester_rejects_redos_bad_regex_and_oversize(client: TestClient) -> None:
    def post(pattern: str, code: str = "a\n"):
        return client.post("/api/codeguard/rules/test", json={"rule": {"kind": "regex", "pattern": pattern}, "filename": "a.py", "code": code})

    assert post(r"(a+)+$").status_code == 422
    assert post(r"(.*)*x").status_code == 422
    assert post("(unclosed").status_code == 422
    assert post("x", "a" * 3000).status_code == 422
    assert client.post("/api/codeguard/rules/test", json={"rule": {"kind": "regex", "pattern": "x" * 700}, "filename": "a.py", "code": "x"}).status_code == 422
    assert client.post("/api/codeguard/rules/test", json={"rule": {"kind": "regex", "pattern": "x"}, "filename": "../../etc/passwd", "code": "x"}).status_code == 422


def test_compare_scans_new_and_fixed_and_isolation(client: TestClient, repo: StorageRepository, settings: RuntimeSettings, tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(APP, encoding="utf-8")
    project = make_project_for(repo, tmp_path)
    s1 = run_job(repo, settings, project, {"engines": ["injection", "secrets"]})
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "k.py").write_text('aws_access_key_id = "AKIA' + 'IOSFODNN7EXAMPLQ"\n', encoding="utf-8")
    s2 = run_job(repo, settings, project, {"engines": ["injection", "secrets"]})
    cmp = client.get(f"/api/projects/{project.project_id}/codeguard/compare", params={"base": s1.scan_id, "head": s2.scan_id}).json()
    assert cmp["summary"] == {"new": 1, "fixed": 1, "unchanged": 0, "hidden_by_triage": 0}
    assert cmp["new"][0]["rule_id"] == "CG-SEC-001" and cmp["fixed"][0]["rule_id"] == "CG-PY-CMDI"

    # a second project cannot read the first project's scans through the compare endpoint
    other = make_project_for(repo, tmp_path)
    r = client.get(f"/api/projects/{other.project_id}/codeguard/compare", params={"base": s1.scan_id, "head": s2.scan_id})
    assert r.status_code == 404


def test_codeguard_module_listed_in_job_modules(client: TestClient) -> None:
    mods = {m["module"]: m for m in client.get("/api/jobs/modules").json()}
    assert "codeguard" in mods
    assert CodeGuardRunner.name == "codeguard"
