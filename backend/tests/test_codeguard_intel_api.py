"""Security baseline / regression, per-scan intelligence endpoints, runtime-to-source correlation and the dashboard,
through real jobs over a real git repository, plus project isolation."""

from __future__ import annotations

import json
import subprocess
import textwrap
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.codeguard.runner import CodeGuardRunner
from app.core.settings import RuntimeSettings
from app.models.common import Confidence, ScanModule, ScanState, Severity, new_id
from app.models.finding import Finding
from app.models.scan import ScanJob
from app.scanners.repo_scan.availability import find_tool
from app.storage.repository import StorageRepository
from tests.conftest import make_project
from tests.test_codeguard_job import make_project_for, run_job

GIT = find_tool("", ["git"])
pytestmark = pytest.mark.skipif(not GIT, reason="git is required for commit/branch provenance")

RUNNER = CodeGuardRunner(git_availability=lambda: GIT)
ENGINES = ["injection", "sast", "authentication", "authorization", "api_security", "sensitive_data"]

V1 = """
    from flask import Flask, request, jsonify
    import sqlite3
    app = Flask(__name__)

    @app.route("/a")
    def a():
        q = request.args.get("q")
        conn = sqlite3.connect("x.db")
        return jsonify(conn.execute("SELECT * FROM t WHERE n = '%s'" % q).fetchall())

    @app.route("/b/<int:uid>")
    @login_required
    def b(uid):
        return jsonify(load(uid))
"""
V2 = """
    from flask import Flask, request, jsonify
    import sqlite3
    app = Flask(__name__)

    @app.route("/a")
    def a():
        q = request.args.get("q")
        conn = sqlite3.connect("x.db")
        return jsonify(conn.execute("SELECT * FROM t WHERE n = ?", (q,)).fetchall())

    @app.route("/b/<int:uid>")
    def b(uid):
        return jsonify(load(uid))

    @app.route("/c")
    def c():
        term = request.args.get("term")
        conn = sqlite3.connect("x.db")
        return jsonify(conn.execute("SELECT * FROM u WHERE n = '%s'" % term).fetchall())
"""


def git(root: Path, *args: str) -> str:
    out = subprocess.run([GIT, "-c", "user.email=t@example.test", "-c", "user.name=t", "-c", "commit.gpgsign=false", *args],
                         cwd=root, check=True, capture_output=True, text=True)
    return out.stdout.strip()


def commit(root: Path, code: str, msg: str) -> str:
    (root / "app.py").write_text(textwrap.dedent(code), encoding="utf-8")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", msg)
    return git(root, "rev-parse", "HEAD")


@pytest.fixture
def world(repo: StorageRepository, settings: RuntimeSettings, tmp_path: Path) -> dict[str, Any]:
    git(tmp_path, "init", "-q", "-b", "main")
    c1 = commit(tmp_path, V1, "v1")
    project = make_project_for(repo, tmp_path)
    s1 = run_job(repo, settings, project, {"engines": ENGINES, "include_git_history": False}, runner=RUNNER)
    c2 = commit(tmp_path, V2, "v2")
    s2 = run_job(repo, settings, project, {"engines": ENGINES, "include_git_history": False}, runner=RUNNER)
    for s in (s1, s2):
        assert s.state in (ScanState.COMPLETED, ScanState.COMPLETED_WITH_WARNINGS), (s.errors, s.warnings)
    return {"project": project, "s1": s1, "s2": s2, "c1": c1, "c2": c2, "root": tmp_path, "repo": repo, "settings": settings}


def P(w: dict[str, Any], tail: str) -> str:
    return f"/api/projects/{w['project'].project_id}/{tail}"


def S(w: dict[str, Any], key: str, tail: str) -> str:
    return f"/api/projects/{w['project'].project_id}/scans/{w[key].scan_id}/codeguard/{tail}"


# --------------------------------------------------------------------------- provenance + history

def test_scan_records_branch_and_commit_and_history_lists_both(client: TestClient, world: dict[str, Any]) -> None:
    summary = json.loads(world["repo"].read_scan_output(world["project"].project_id, world["s1"].scan_id, "codeguard_summary.json"))
    assert summary["source"]["commit"] == world["c1"] and summary["source"]["branch"] == "main"
    r = client.get(P(world, "codeguard/history"))
    assert r.status_code == 200, r.text
    scans = r.json()["scans"]
    assert [s["commit"] for s in scans] == [world["c1"], world["c2"]]
    assert r.json()["branches"] == {"main": 2}


# -------------------------------------------------------------------------------- baseline

def test_baseline_defaults_to_first_scan_and_compares_the_latest(client: TestClient, world: dict[str, Any]) -> None:
    r = client.get(P(world, "codeguard/baseline"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["baseline"]["scan_id"] == world["s1"].scan_id and body["baseline_reason"] == "first scan recorded for this branch"
    cmp = body["comparison"]
    assert cmp["summary"]["new"] >= 1, cmp["summary"]            # the new /c SQL injection
    assert cmp["summary"]["fixed"] >= 1, cmp["summary"]          # /a was parameterised
    titles = " ".join(f["title"] for f in cmp["new"])
    assert "SQL" in titles
    # the baseline scan itself is never rewritten by comparing
    before = json.loads(world["repo"].read_scan_output(world["project"].project_id, world["s1"].scan_id, "codeguard_findings.json"))
    assert before["findings"], "baseline findings are still listed after the fix"


def test_control_regression_detects_removed_authentication(client: TestClient, world: dict[str, Any]) -> None:
    r = client.get(P(world, f"codeguard/regression?base={world['s1'].scan_id}&head={world['s2'].scan_id}&threshold=high"))
    assert r.status_code == 200, r.text
    reg = r.json()["regression"]
    assert reg["detected"] is True
    assert any(c["route"].endswith("/b/<int:uid>") or "/b/" in c["route"] for c in reg["control_regressions"]), reg
    assert r.json()["kind"] == "commit"
    assert any("same commit" in c for c in r.json()["caveats"]) is False


def test_branch_and_commit_selectors_resolve_to_scans(client: TestClient, world: dict[str, Any]) -> None:
    r = client.get(P(world, f"codeguard/regression?base_commit={world['c1'][:10]}&head_commit={world['c2'][:10]}"))
    assert r.status_code == 200, r.text
    assert r.json()["base"]["scan_id"] == world["s1"].scan_id and r.json()["head"]["scan_id"] == world["s2"].scan_id
    assert client.get(P(world, "codeguard/regression?base_commit=0000000")).status_code == 404
    assert client.get(P(world, "codeguard/regression?threshold=bogus")).status_code == 422


def test_reopened_when_a_fixed_finding_comes_back(client: TestClient, world: dict[str, Any]) -> None:
    commit(world["root"], V1, "revert")
    s3 = run_job(world["repo"], world["settings"], world["project"], {"engines": ENGINES, "include_git_history": False}, runner=RUNNER)
    r = client.get(P(world, f"codeguard/regression?base={world['s2'].scan_id}&head={s3.scan_id}"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["summary"]["reopened"] >= 1, body["summary"]
    assert any("SQL" in f["title"] for f in body["reopened"])
    # against the baseline the same finding is simply existing
    vs_base = client.get(P(world, f"codeguard/regression?base={world['s1'].scan_id}&head={s3.scan_id}")).json()
    assert any("SQL" in f["title"] for f in vs_base["existing"])


def test_absence_is_not_a_fix_when_the_engine_did_not_run(client: TestClient, world: dict[str, Any]) -> None:
    s3 = run_job(world["repo"], world["settings"], world["project"], {"engines": ["secrets"], "include_git_history": False}, runner=RUNNER)
    body = client.get(P(world, f"codeguard/regression?base={world['s2'].scan_id}&head={s3.scan_id}")).json()
    assert body["summary"]["fixed"] == 0, body["summary"]
    assert body["summary"]["not_assessed"] >= 1
    assert all("did not run" in f["note"] for f in body["not_assessed"])


def test_marking_a_baseline_is_audited_and_changes_the_reference(client: TestClient, world: dict[str, Any]) -> None:
    r = client.post(P(world, "codeguard/baseline"), json={"scan_id": world["s2"].scan_id})
    assert r.status_code == 200, r.text
    body = client.get(P(world, "codeguard/baseline")).json()
    assert body["baseline"]["scan_id"] == world["s2"].scan_id and body["baseline_reason"] == "marked by an operator"
    assert "comparison" not in body  # latest scan is the baseline: nothing to compare
    events = world["repo"].audit.list(project_id=world["project"].project_id, action="codeguard_baseline_set").items  # type: ignore[arg-type]
    assert [e.target_ids for e in events] == [[world["s2"].scan_id]]
    assert client.post(P(world, "codeguard/baseline"), json={"scan_id": "scan_" + "0" * 26}).status_code in (400, 404, 422)


# -------------------------------------------------------------------------- per-scan endpoints

def test_attack_paths_reachability_graph_and_dataflow_endpoints(client: TestClient, world: dict[str, Any]) -> None:
    ap = client.get(S(world, "s2", "attack-paths")).json()
    assert ap["total"] >= 1 and all(p["confidence"] != "confirmed" for p in ap["paths"])
    assert any(p["entry"]["path"] == "/c" for p in ap["paths"])
    assert client.get(S(world, "s2", "attack-paths?risk=nonexistent")).json()["total"] == 0
    rc = client.get(S(world, "s2", "reachability")).json()
    assert rc["summary"]["by_state"]["confirmed_reachable"] >= 1
    assert rc["call_graph"]["entry_points"] == 3
    assert all(f["title"] for f in rc["findings"])
    only = client.get(S(world, "s2", "reachability?state=unknown")).json()
    assert all(f["state"] == "unknown" for f in only["findings"])
    g = client.get(S(world, "s2", "graph")).json()
    assert g["counts"]["nodes"] > 0 and "route" in g["counts"]["node_types"]
    routes = client.get(S(world, "s2", "graph?node_type=route")).json()
    assert routes["returned_nodes"] == 3 and all(n["type"] == "route" for n in routes["nodes"])
    hood = client.get(S(world, "s2", f"graph?neighbors_of={routes['nodes'][0]['id']}")).json()
    assert hood["returned_nodes"] >= 2 and hood["edges"]
    assert client.get(S(world, "s2", "graph?node_type=banana")).status_code == 422
    df = client.get(S(world, "s2", "dataflow")).json()
    assert "policy" in df and df["note"]
    pol = client.get("/api/codeguard/data-policy").json()
    assert {c["key"] for c in pol["categories"]} >= {"password", "auth_token", "payment_card", "identity", "financial", "personal", "private_key"}


def test_intelligence_endpoints_are_project_scoped(client: TestClient, repo: StorageRepository, world: dict[str, Any]) -> None:
    other = repo.create_project(make_project())
    sid = world["s2"].scan_id
    for tail in ("attack-paths", "reachability", "graph", "dataflow", "runtime-correlation"):
        r = client.get(f"/api/projects/{other.project_id}/scans/{sid}/codeguard/{tail}")
        assert r.status_code == 404, (tail, r.status_code)
    assert client.get(f"/api/projects/{other.project_id}/codeguard/history").json()["scans"] == []
    assert client.get(f"/api/projects/{other.project_id}/codeguard/intelligence").json()["empty"] is True
    assert client.post(f"/api/projects/{other.project_id}/codeguard/baseline", json={"scan_id": sid}).status_code == 404


def test_scan_for_another_module_is_not_served_as_codeguard(client: TestClient, repo: StorageRepository, world: dict[str, Any]) -> None:
    fake = ScanJob(scan_id=new_id("scan"), project_id=world["project"].project_id, module=ScanModule.WEB_APP, state=ScanState.COMPLETED)
    repo.create_scan(fake)
    r = client.get(f"/api/projects/{world['project'].project_id}/scans/{fake.scan_id}/codeguard/attack-paths")
    assert r.status_code == 404


# ----------------------------------------------------------------------- runtime correlation

def dast_finding(repo: StorageRepository, project_id: str, **kw: Any) -> Finding:
    base: dict[str, Any] = dict(finding_id=new_id("finding"), project_id=project_id, title="Runtime SQL injection", category="web_injection",
                                severity=Severity.HIGH, confidence=Confidence.PROBABLE, cwe_ids=[89], url="https://shop.test/a?q=1", method="GET",
                                parameter="q", verification_state="automated_evidence")
    base.update(kw)
    return repo.create_finding(Finding(**base))


def corr(client: TestClient, w: dict[str, Any], key: str = "s2") -> dict[str, dict[str, Any]]:
    r = client.get(S(w, key, "runtime-correlation"))
    assert r.status_code == 200, r.text
    return {f"{x['rule_id']}|{x['endpoint']}": x for x in r.json()["findings"]}, r.json()  # type: ignore[return-value]


def sqli(rows: dict[str, dict[str, Any]], route: str) -> dict[str, Any]:
    return next(v for k, v in rows.items() if k.startswith("CG-PY-SQLI") and route in v["endpoint"])


def test_without_runtime_scans_everything_is_static_only(client: TestClient, world: dict[str, Any]) -> None:
    rows, body = corr(client, world)
    assert body["summary"]["runtime_confirmed"] == 0 and body["runtime_scans_available"] == 0
    assert sqli(rows, "/c")["status"] == "static_only"
    assert "no runtime scan has been run" in sqli(rows, "/c")["reason"]


def test_runtime_finding_of_same_class_confirms_and_other_class_only_correlates(client: TestClient, repo: StorageRepository, world: dict[str, Any]) -> None:
    pid = world["project"].project_id
    dast_finding(repo, pid, url="https://shop.test/c?term=1", parameter="term")
    dast_finding(repo, pid, title="Missing header", category="web_headers", cwe_ids=[693], url="https://shop.test/b/7", method="GET",
                 severity=Severity.LOW, parameter="")
    rows, body = corr(client, world)
    c = sqli(rows, "/c")
    assert c["status"] == "runtime_confirmed" and c["runtime_findings"][0]["parameter"] == "term"
    assert body["repository"]["commit"] == world["c2"] and body["repository"]["branch"] == "main"
    assert body["assessment"] == pid
    assert body["summary"]["runtime_confirmed"] >= 1


def test_false_positive_and_low_confidence_runtime_findings_do_not_confirm(client: TestClient, repo: StorageRepository, world: dict[str, Any]) -> None:
    pid = world["project"].project_id
    fp = dast_finding(repo, pid, url="https://shop.test/c?term=1")
    repo.update_finding(pid, fp.finding_id, lambda f: f.model_copy(update={"analyst_status": "false_positive"}))
    rows, _ = corr(client, world)
    assert sqli(rows, "/c")["status"] != "runtime_confirmed"
    dast_finding(repo, pid, url="https://shop.test/c?term=1", confidence=Confidence.POTENTIAL, verification_state="unverified")
    rows, _ = corr(client, world)
    assert sqli(rows, "/c")["status"] == "runtime_correlated"


def test_passed_runtime_check_is_not_reproduced_and_never_removes_the_finding(client: TestClient, repo: StorageRepository, world: dict[str, Any]) -> None:
    pid = world["project"].project_id
    web = ScanJob(scan_id=new_id("scan"), project_id=pid, module=ScanModule.WEB_APP, state=ScanState.COMPLETED)
    repo.create_scan(web)
    rule_id = next(r for r, rule in __import__("app.scanners.webapp.rules", fromlist=["RULES"]).RULES.items() if 89 in rule.cwe)
    cov = {"results": [{"rule_id": rule_id, "outcome": "pass", "subject": "https://shop.test/c?term=x", "rationale": "ok"}]}
    repo.write_scan_output(pid, web.scan_id, "coverage.json", json.dumps(cov).encode())
    rows, body = corr(client, world)
    c = sqli(rows, "/c")
    assert c["status"] == "not_reproduced" and "not evidence" in c["caveat"]
    assert body["total"] == len(rows)
    # the source finding is still present in the scan results
    findings = json.loads(repo.read_scan_output(pid, world["s2"].scan_id, "codeguard_findings.json"))["findings"]
    assert any(f["fingerprint"] == c["fingerprint"] for f in findings)
    # a skipped check on the same endpoint is inconclusive, not a pass
    cov["results"][0]["outcome"] = "skipped"
    repo.write_scan_output(pid, web.scan_id, "coverage.json", json.dumps(cov).encode())
    rows, _ = corr(client, world)
    assert sqli(rows, "/c")["status"] == "inconclusive"
    # a different, unrelated endpoint stays static-only
    assert sqli(rows, "/a")["status"] in ("static_only", "inconclusive") if any("/a" in k for k in rows) else True


# ------------------------------------------------------------------------------- dashboard

def test_dashboard_numbers_come_from_stored_data(client: TestClient, repo: StorageRepository, world: dict[str, Any]) -> None:
    r = client.get(P(world, "codeguard/intelligence"))
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["empty"] is False and d["scan"]["scan_id"] == world["s2"].scan_id
    assert [t["scan_id"] for t in d["trend"]] == [world["s1"].scan_id, world["s2"].scan_id]
    assert d["trend"][0]["new"] is None and d["trend"][1]["new"] >= 1 and d["trend"][1]["regression"] is True
    assert d["regression_scans"] == 1
    assert d["vs_baseline"]["baseline_scan"] == world["s1"].scan_id
    assert d["posture"]["routes"] == 3 and d["posture"]["routes_unauthenticated"] >= 1
    states = d["reachability"]["by_state"]
    detail = json.loads(repo.read_scan_output(world["project"].project_id, world["s2"].scan_id, "codeguard_reachability.json"))
    assert sum(states.values()) == len(detail["findings"])
    assert d["attack_paths"]["summary"]["total"] == len(json.loads(
        repo.read_scan_output(world["project"].project_id, world["s2"].scan_id, "codeguard_attack_paths.json"))["paths"])
    sla = d["sla"]
    assert sla["open"] >= 1 and set(sla["targets_days"]) >= {"critical", "high", "medium", "low"}
    assert sla["open_breaching"] == 0  # findings were just created
    assert d["runtime_correlation"]["static_only"] >= 1
    # SLA targets are configurable and a zero-age finding never breaches a 1-day target
    d2 = client.get(P(world, "codeguard/intelligence?sla_high=1&sla_critical=1")).json()
    assert d2["sla"]["targets_days"]["high"] == 1
    # selecting the earlier scan changes the head
    d3 = client.get(P(world, f"codeguard/intelligence?scan_id={world['s1'].scan_id}")).json()
    assert d3["scan"]["scan_id"] == world["s1"].scan_id and len(d3["trend"]) == 1


def test_analyst_triage_feeds_the_sla_numbers(client: TestClient, repo: StorageRepository, world: dict[str, Any]) -> None:
    pid = world["project"].project_id
    items = repo.list_findings(pid, limit=500).items
    cg = [f for f in items if f.category.startswith("codeguard_")]
    assert cg
    before = client.get(P(world, "codeguard/intelligence")).json()["sla"]
    repo.update_finding(pid, cg[0].finding_id, lambda f: f.model_copy(update={"analyst_status": "fixed"}))
    after = client.get(P(world, "codeguard/intelligence")).json()["sla"]
    assert after["fixed"] == before["fixed"] + 1 and after["open"] == before["open"] - 1
    assert after["median_days_to_fix_approx"] is not None
    assert datetime.now(UTC).year >= 2026  # keeps the import used if the audit helper changes
