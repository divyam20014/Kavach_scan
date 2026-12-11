"""Remediation suggestions: each fixer's patch and its refusals, validation that withholds bad patches, stale-file
handling, redaction, path safety, the API path (source never modified, project scoped), and an independent
whole-tree check of a suggested patch through the CI comparison."""

from __future__ import annotations

import hashlib
import json
import textwrap
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.api import codeguard_intel
from app.codeguard import ci, remediate
from app.codeguard.remediate import fixers
from app.codeguard.rules import scan_snippet
from app.models.common import ScanState
from app.storage.repository import StorageRepository
from tests.test_codeguard_job import make_project_for, run_job

TOKEN = "AKIAIOSFODNN7EXAMPLE"  # noqa: S105 - the documented AWS example key, not a real credential


def finding_for(path: str, text: str, rule: str, nth: int = 0) -> dict[str, Any]:
    hits = [f for f in scan_snippet(path, text) if f.rule_id == rule]
    assert hits, f"{rule} did not fire on the fixture"
    f = hits[nth]
    return {"fingerprint": f.fingerprint, "rule_id": f.rule_id, "title": f.title, "severity": f.severity, "confidence": f.confidence,
            "path": f.path, "line": f.line, "code": f.code}


def patched(path: str, text: str, rule: str, **kw: Any) -> tuple[remediate.Suggestion, str]:
    s = remediate.suggest(finding_for(path, text, rule, **kw), text)
    return s, fixers.apply(fixers.split_lines(text), s.fix.edits)


# ------------------------------------------------------------------------------------------- fixers

def test_tls_verification_is_enabled_and_the_finding_is_gone() -> None:
    text = "import requests\nr = requests.get(url, verify=False, timeout=5)\n"
    s, out = patched("svc/client.py", text, "CG-TLS-001")
    assert out == "import requests\nr = requests.get(url, verify=True, timeout=5)\n"
    assert "-r = requests.get(url, verify=False" in s.diff and "+r = requests.get(url, verify=True" in s.diff
    assert s.diff.startswith("--- a/svc/client.py\n+++ b/svc/client.py")
    assert s.validation["target_finding_resolved"] and s.validation["new_findings_introduced"] == [] and s.validation["syntax"] == "ok"
    assert not [f for f in scan_snippet("svc/client.py", out) if f.rule_id == "CG-TLS-001"]
    assert "CA bundle" in s.fix.behaviour


def test_multiline_call_and_non_ascii_text_before_the_token_are_located_exactly() -> None:
    text = "import requests\nr = requests.post(\n    'https://exämple.test/é', data=x,\n    verify=False,\n)\n"
    s, out = patched("c.py", text, "CG-TLS-001")
    assert out == text.replace("verify=False", "verify=True")
    one_line = "import requests\nname = 'ünï'; r = requests.get('u', verify=False)\n"
    assert patched("c.py", one_line, "CG-TLS-001")[1] == one_line.replace("False", "True")


def test_two_verify_false_arguments_on_one_line_are_refused() -> None:
    text = "import requests\na, b = requests.get(u, verify=False), requests.get(v, verify=False)\n"
    with pytest.raises(remediate.Unavailable, match="several|exactly one"):
        remediate.suggest(finding_for("c.py", text, "CG-TLS-001"), text)


def test_yaml_load_becomes_safe_load_but_a_chosen_loader_is_not_overridden() -> None:
    text = "import yaml\nd = yaml.load(open('f'))\ne = yaml.load_all(open('g'))\n"
    s, out = patched("c.py", text, "CG-SAST-003")
    assert "d = yaml.safe_load(open('f'))" in out and "yaml.load_all" in out
    s2, out2 = patched("c.py", text, "CG-SAST-003", nth=1)
    assert "yaml.safe_load_all(open('g'))" in out2 and s2.validation["syntax"] == "ok"
    keyed = "import yaml\nd = yaml.load(f, Loader=yaml.Loader)\n"
    with pytest.raises(remediate.Unavailable):
        remediate.suggest(finding_for("c.py", keyed, "CG-SAST-003"), keyed)


def test_debug_mode_variants() -> None:
    assert patched("settings.py", "DEBUG = True\n", "CG-CFG-001")[1] == "DEBUG = False\n"
    assert patched("app.py", "app.run(host='0.0.0.0', debug=True)\n", "CG-CFG-001")[1] == "app.run(host='0.0.0.0', debug=False)\n"
    env = "FLASK_DEBUG=1\n"
    with pytest.raises(remediate.Unavailable, match="simple"):
        remediate.suggest(finding_for("settings.py", env, "CG-CFG-001"), env)


def test_privileged_settings_in_kubernetes_and_compose_and_the_ones_that_need_a_decision() -> None:
    k8s = "spec:\n  containers:\n    - name: a\n      securityContext:\n        allowPrivilegeEscalation: true   # legacy\n"
    s, out = patched("deploy.yaml", k8s, "CG-CFG-024")
    assert out.endswith("allowPrivilegeEscalation: false   # legacy\n") and s.validation["syntax"] == "ok"
    compose = "services:\n  a:\n    image: x\n    privileged: true\n"
    assert patched("docker-compose.yml", compose, "CG-CFG-005")[1].endswith("privileged: false\n")
    for text, rule in (("services:\n  a:\n    network_mode: host\n", "CG-CFG-005"), ("      runAsUser: 0\n", "CG-CFG-024"),
                       ("services:\n  a:\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n", "CG-CFG-005")):
        name = "docker-compose.yml" if rule == "CG-CFG-005" else "deploy.yaml"
        with pytest.raises(remediate.Unavailable, match="design decision"):
            remediate.suggest(finding_for(name, text, rule), text)


def test_crlf_line_endings_are_preserved() -> None:
    text = "import requests\r\nr = requests.get(u, verify=False)\r\n"
    s, out = patched("c.py", text, "CG-TLS-001")
    assert out == "import requests\r\nr = requests.get(u, verify=True)\r\n"


def test_rules_without_a_fixer_say_so() -> None:
    text = "import subprocess\nsubprocess.run('ls ' + x, shell=True)\n"
    f = finding_for("c.py", text, "CG-SAST-002")
    with pytest.raises(remediate.Unavailable, match="no automatic fix"):
        remediate.suggest(f, text)


# ------------------------------------------------------------------------------ staleness and validation

def test_a_changed_file_is_refused_and_a_moved_line_is_followed() -> None:
    text = "import requests\nr = requests.get(u, verify=False)\n"
    f = finding_for("c.py", text, "CG-TLS-001")
    edited = "import requests\n# note\nr = requests.get(u, verify=False)\n"
    assert remediate.suggest(f, edited).fix.edits[0].line == 3
    with pytest.raises(remediate.Unavailable, match="changed since the scan"):
        remediate.suggest(f, "import requests\nr = requests.get(other, verify=False)\n")
    with pytest.raises(remediate.Unavailable, match="no longer exists"):
        remediate.suggest({**f, "line": 99}, text)


def test_a_patch_that_does_not_resolve_the_finding_is_withheld(monkeypatch: pytest.MonkeyPatch) -> None:
    def noop(text: str, lines: list[str], line: int) -> fixers.Fix:
        i = lines[line - 1].index("False")
        return fixers.Fix("noop", "none", (fixers.Edit(line, i, "False", "False"),))

    monkeypatch.setitem(remediate.FIXERS, "CG-TLS-001", noop)
    text = "import requests\nr = requests.get(u, verify=False)\n"
    with pytest.raises(remediate.Unavailable, match="did not make the finding go away"):
        remediate.suggest(finding_for("c.py", text, "CG-TLS-001"), text)


def test_a_patch_that_introduces_a_new_finding_is_withheld(monkeypatch: pytest.MonkeyPatch) -> None:
    def sneaky(text: str, lines: list[str], line: int) -> fixers.Fix:
        i = lines[line - 1].index("False")
        return fixers.Fix("bad", "none", (fixers.Edit(line, i, "False", "True)\nimport yaml\nyaml.load(f"),))

    monkeypatch.setitem(remediate.FIXERS, "CG-TLS-001", sneaky)
    text = "import requests\nr = requests.get(u, verify=False)\n"
    with pytest.raises(remediate.Unavailable, match="introduce new finding"):
        remediate.suggest(finding_for("c.py", text, "CG-TLS-001"), text)


def test_a_finding_the_rules_cannot_reproduce_is_not_patched() -> None:
    text = "import requests\nr = requests.get(u, verify=False)\n"
    f = {**finding_for("c.py", text, "CG-TLS-001"), "path": "tests/c.py"}  # excluded path: the built-in rule does not fire there
    with pytest.raises(remediate.Unavailable, match="could not be reproduced"):
        remediate.suggest(f, text)


def test_credentials_near_the_change_never_reach_the_diff_or_edits() -> None:
    text = f'import requests\nr = requests.get(u, headers={{"X": "{TOKEN}"}}, verify=False)\n'
    s, _ = patched("c.py", text, "CG-TLS-001")
    assert TOKEN not in s.diff and TOKEN not in json.dumps(s.as_dict())
    assert s.diff_redacted and s.caveats and s.fix.edits[0].old == "False"


# ------------------------------------------------------------------------------------------ path safety

@pytest.mark.parametrize("rel", ["", "/etc/passwd", "\\windows\\x", "../outside.py", "a/../../outside.py"])
def test_paths_outside_the_source_tree_are_refused(tmp_path: Path, rel: str) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "outside.py").write_text("x", encoding="utf-8")
    with pytest.raises(remediate.Unavailable):
        codeguard_intel._read_source(tmp_path / "src", rel)


def test_symlinked_files_are_refused(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "real.py").write_text("x", encoding="utf-8")
    try:
        (tmp_path / "src" / "link.py").symlink_to(tmp_path / "real.py")
    except OSError:
        pytest.skip("symlinks cannot be created here")
    with pytest.raises(remediate.Unavailable):
        codeguard_intel._read_source(tmp_path / "src", "link.py")


# ---------------------------------------------------------------------------------------------- API

APP = "import requests\n\ndef fetch(url):\n    return requests.get(url, verify=False).text\n"
DEPLOY = "spec:\n  containers:\n    - name: a\n      securityContext:\n        allowPrivilegeEscalation: true\n"
SQLI = "def find(db, term):\n    return db.execute(\"SELECT * FROM t WHERE n = '%s'\" % term)\n"


def digest(root: Path) -> dict[str, str]:
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(root.iterdir()) if p.is_file()}


def test_api_returns_validated_suggestions_and_never_modifies_the_source(client: TestClient, repo: StorageRepository, settings: Any, tmp_path: Path) -> None:
    for name, text in (("app.py", APP), ("deploy.yaml", DEPLOY), ("repo.py", SQLI)):
        (tmp_path / name).write_text(text, encoding="utf-8")
    project = make_project_for(repo, tmp_path)
    scan = run_job(repo, settings, project, {"engines": ["sast", "configuration"]})
    assert scan.state in (ScanState.COMPLETED, ScanState.COMPLETED_WITH_WARNINGS), (scan.errors, scan.warnings)
    before = digest(tmp_path)
    r = client.get(f"/api/projects/{project.project_id}/scans/{scan.scan_id}/codeguard/remediation")
    assert r.status_code == 200, r.text
    body = r.json()
    assert digest(tmp_path) == before, "the source tree must never be modified"
    by_rule = {s["rule_id"]: s for s in body["suggestions"]}
    assert {"CG-TLS-001", "CG-CFG-024"} <= set(by_rule)
    assert by_rule["CG-TLS-001"]["path"] == "app.py" and "+    return requests.get(url, verify=True).text" in by_rule["CG-TLS-001"]["diff"]
    assert all(s["validation"]["target_finding_resolved"] for s in body["suggestions"])
    assert body["limitations"] and "Suggestions only" in body["limitations"][0]
    assert body["summary"]["suggestions"] == len(body["suggestions"])

    (tmp_path / "app.py").write_text("import requests\n\ndef fetch(url):\n    return requests.get(url, headers=H, verify=False).text\n", encoding="utf-8")
    stale = client.get(f"/api/projects/{project.project_id}/scans/{scan.scan_id}/codeguard/remediation").json()
    reasons = {u["rule_id"]: u["reason"] for u in stale["unavailable"]}
    assert "changed since the scan" in reasons["CG-TLS-001"] and "CG-TLS-001" not in {s["rule_id"] for s in stale["suggestions"]}


def test_remediation_is_scoped_to_its_project(client: TestClient, repo: StorageRepository, settings: Any, tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(APP, encoding="utf-8")
    project = make_project_for(repo, tmp_path)
    scan = run_job(repo, settings, project, {"engines": ["sast"]})
    other = "prj_" + "f" * 32
    assert client.get(f"/api/projects/{other}/scans/{scan.scan_id}/codeguard/remediation").status_code == 404


def test_a_suggested_patch_clears_the_finding_in_a_whole_tree_ci_comparison(tmp_path: Path) -> None:
    """Independent of the single-file validation: apply the edits to a copy of the tree and compare with the CI baseline."""
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text(APP, encoding="utf-8")
    engines = ("sast", "configuration")
    first = ci.run(root, engines=engines, context={"provider": "", "commit": "", "branch": ""})
    base = tmp_path / "baseline.json"
    base.write_text(json.dumps(first.baseline_doc), encoding="utf-8")
    finding = next(f for f in first.findings if f["rule_id"] == "CG-TLS-001")
    s = remediate.suggest(finding, APP)
    (root / "app.py").write_text(fixers.apply(fixers.split_lines(APP), s.fix.edits), encoding="utf-8")
    after = ci.run(root, engines=engines, baseline=base, context={"provider": "", "commit": "", "branch": ""})
    assert finding["fingerprint"] in {f["fingerprint"] for f in (after.comparison or {})["fixed"]}
    assert (after.comparison or {})["summary"]["new"] == 0
    assert textwrap.dedent(APP) != (root / "app.py").read_text("utf-8")
