"""Custom SAST + infrastructure-as-code scanner (replaces Semgrep and Trivy's
misconfiguration scanner): one true-positive and one true-negative fixture per rule
category, plus the safety contract (malformed files degrade to a warning, never a crash)."""

from __future__ import annotations

from pathlib import Path

from app.models.common import Confidence, Severity
from app.scanners.repo_scan.sast_scanner import SastScanError, scan


def _rule_ids(tmp_path: Path, **kw: object) -> set[str]:
    findings, _ = scan(tmp_path, **kw)  # type: ignore[arg-type]
    return {f.rule_id for f in findings}


# ---------------------------------------------------------------------- Python (AST)


def test_subprocess_shell_true_is_detected(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("import subprocess\nsubprocess.run('ls', shell=True)\n")
    assert "py-subprocess-shell-true" in _rule_ids(tmp_path)


def test_subprocess_without_shell_true_is_not_flagged(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("import subprocess\nsubprocess.run(['ls'])\n")
    assert "py-subprocess-shell-true" not in _rule_ids(tmp_path)


def test_os_system_is_detected(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("import os\nos.system('ls')\n")
    assert "py-os-system" in _rule_ids(tmp_path)


def test_eval_is_detected(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("eval(user_input)\n")
    assert "py-eval-exec" in _rule_ids(tmp_path)


def test_pickle_loads_is_detected(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("import pickle\npickle.loads(data)\n")
    assert "py-pickle-load" in _rule_ids(tmp_path)


def test_json_loads_is_not_flagged_as_pickle(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("import json\njson.loads(data)\n")
    assert "py-pickle-load" not in _rule_ids(tmp_path)


def test_yaml_load_without_safe_loader_is_detected(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("import yaml\nyaml.load(data)\n")
    assert "py-yaml-unsafe-load" in _rule_ids(tmp_path)


def test_yaml_load_with_safe_loader_is_not_flagged(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("import yaml\nyaml.load(data, Loader=yaml.SafeLoader)\n")
    assert "py-yaml-unsafe-load" not in _rule_ids(tmp_path)


def test_md5_used_for_security_is_detected(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(password)\n")
    assert "py-weak-hash" in _rule_ids(tmp_path)


def test_md5_with_usedforsecurity_false_is_not_flagged(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text(
        "import hashlib\nhashlib.md5(data, usedforsecurity=False)\n"
    )
    assert "py-weak-hash" not in _rule_ids(tmp_path)


def test_requests_verify_false_is_detected(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("import requests\nrequests.get(url, verify=False)\n")
    assert "py-tls-verify-disabled" in _rule_ids(tmp_path)


def test_dynamic_sql_execute_is_detected(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text(
        'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n'
    )
    assert "py-dynamic-sql" in _rule_ids(tmp_path)


def test_parameterized_execute_is_not_flagged(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text(
        'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))\n'
    )
    assert "py-dynamic-sql" not in _rule_ids(tmp_path)


def test_bind_all_interfaces_is_detected(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("app.run(host='0.0.0.0')\n")
    assert "py-bind-all-interfaces" in _rule_ids(tmp_path)


def test_rule_has_severity_confidence_and_remediation(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("eval(x)\n")
    findings, _ = scan(tmp_path)
    f = next(f for f in findings if f.rule_id == "py-eval-exec")
    assert f.severity == Severity.HIGH
    assert f.confidence == Confidence.PROBABLE
    assert f.cwe_ids == [95]
    assert f.remediation


def test_malformed_python_file_degrades_to_a_warning_not_a_crash(tmp_path: Path) -> None:
    (tmp_path / "broken.py").write_text("def f(:\n  this is not python\n")
    findings, warnings = scan(tmp_path)
    assert findings == []
    assert any("could not parse" in w for w in warnings)


# ---------------------------------------------------------------------- other languages (regex)


def test_js_eval_is_detected(tmp_path: Path) -> None:
    (tmp_path / "a.js").write_text("eval(userInput);\n")
    assert "js-eval" in _rule_ids(tmp_path)


def test_js_tls_verify_disabled_is_detected(tmp_path: Path) -> None:
    (tmp_path / "a.ts").write_text("const opts = { rejectUnauthorized: false };\n")
    assert "js-tls-verify-disabled" in _rule_ids(tmp_path)


def test_go_insecure_skip_verify_is_detected(tmp_path: Path) -> None:
    (tmp_path / "main.go").write_text("tls.Config{InsecureSkipVerify: true}\n")
    assert "go-tls-insecure-skip-verify" in _rule_ids(tmp_path)


def test_java_weak_hash_is_detected(tmp_path: Path) -> None:
    (tmp_path / "A.java").write_text('MessageDigest.getInstance("MD5");\n')
    assert "java-weak-hash" in _rule_ids(tmp_path)


# ---------------------------------------------------------------------- infrastructure-as-code


def test_iac_checks_are_off_by_default(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text("FROM python:latest\n")
    assert _rule_ids(tmp_path) == set()


def test_dockerfile_latest_tag_is_detected_when_iac_checks_enabled(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text("FROM python:latest\nUSER appuser\n")
    assert "iac-docker-latest-tag" in _rule_ids(tmp_path, iac_checks=True)


def test_dockerfile_pinned_tag_is_not_flagged(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text("FROM python:3.12.4-slim\nUSER appuser\n")
    assert "iac-docker-latest-tag" not in _rule_ids(tmp_path, iac_checks=True)


def test_dockerfile_scratch_base_is_not_flagged(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text("FROM scratch\nUSER appuser\n")
    assert "iac-docker-latest-tag" not in _rule_ids(tmp_path, iac_checks=True)


def test_dockerfile_without_user_instruction_is_detected(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text("FROM python:3.12.4-slim\nRUN pip install x\n")
    assert "iac-docker-runs-as-root" in _rule_ids(tmp_path, iac_checks=True)


def test_dockerfile_with_user_instruction_is_not_flagged(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        "FROM python:3.12.4-slim\nUSER appuser\nRUN pip install x\n"
    )
    assert "iac-docker-runs-as-root" not in _rule_ids(tmp_path, iac_checks=True)


def test_dockerfile_hardcoded_secret_env_is_detected(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        "FROM python:3.12.4-slim\nUSER appuser\nENV API_KEY=sk_live_abcdef1234567890\n"
    )
    assert "iac-docker-hardcoded-secret" in _rule_ids(tmp_path, iac_checks=True)


def test_dockerfile_secret_env_from_build_arg_is_not_flagged(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        "FROM python:3.12.4-slim\nUSER appuser\nENV API_KEY=$API_KEY\n"
    )
    assert "iac-docker-hardcoded-secret" not in _rule_ids(tmp_path, iac_checks=True)


def test_kubernetes_privileged_container_is_detected(tmp_path: Path) -> None:
    (tmp_path / "deploy.yaml").write_text(
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      containers:\n"
        "      - name: app\n"
        "        image: myapp:1.2.3\n"
        "        securityContext:\n"
        "          privileged: true\n"
    )
    assert "iac-k8s-privileged" in _rule_ids(tmp_path, iac_checks=True)


def test_kubernetes_non_privileged_with_run_as_non_root_is_not_flagged(tmp_path: Path) -> None:
    (tmp_path / "deploy.yaml").write_text(
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      securityContext:\n"
        "        runAsNonRoot: true\n"
        "      containers:\n"
        "      - name: app\n"
        "        image: myapp:1.2.3\n"
    )
    rules = _rule_ids(tmp_path, iac_checks=True)
    assert "iac-k8s-privileged" not in rules
    assert "iac-k8s-no-run-as-non-root" not in rules


def test_kubernetes_host_network_is_detected(tmp_path: Path) -> None:
    (tmp_path / "deploy.yaml").write_text(
        "apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: true\n  containers: []\n"
    )
    assert "iac-k8s-host-namespace" in _rule_ids(tmp_path, iac_checks=True)


def test_non_kubernetes_yaml_is_not_treated_as_a_manifest(tmp_path: Path) -> None:
    (tmp_path / "config.yaml").write_text("name: my-app\nversion: 1.0\n")
    assert _rule_ids(tmp_path, iac_checks=True) == set()


def test_terraform_open_cidr_is_detected(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        'resource "aws_security_group_rule" "x" {\n  cidr_blocks = ["0.0.0.0/0"]\n}\n'
    )
    assert "iac-terraform-open-cidr" in _rule_ids(tmp_path, iac_checks=True)


def test_terraform_restricted_cidr_is_not_flagged(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        'resource "aws_security_group_rule" "x" {\n  cidr_blocks = ["10.0.0.0/16"]\n}\n'
    )
    assert "iac-terraform-open-cidr" not in _rule_ids(tmp_path, iac_checks=True)


def test_terraform_public_bucket_acl_is_detected(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        'resource "aws_s3_bucket_acl" "x" {\n  acl = "public-read"\n}\n'
    )
    assert "iac-terraform-public-bucket" in _rule_ids(tmp_path, iac_checks=True)


def test_malformed_yaml_is_skipped_not_fatal(tmp_path: Path) -> None:
    (tmp_path / "broken.yaml").write_text("key: [unterminated\n")
    findings, warnings = scan(tmp_path, iac_checks=True)
    assert findings == []  # unparseable YAML never becomes a k8s manifest; no crash


def test_scanning_a_non_directory_raises(tmp_path: Path) -> None:
    file_path = tmp_path / "not_a_dir.txt"
    file_path.write_text("x\n")
    try:
        scan(file_path)
    except SastScanError:
        pass
    else:
        raise AssertionError("expected SastScanError")


def test_file_budget_is_enforced_and_disclosed(tmp_path: Path) -> None:
    for i in range(5):
        (tmp_path / f"f{i}.py").write_text("eval(x)\n")
    _, warnings = scan(tmp_path, max_files=2)
    assert any("file budget" in w for w in warnings)
