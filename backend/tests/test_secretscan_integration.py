"""The shared core behind CodeGuard, the repository scan and git history."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.codeguard import engine, gitlog
from app.codeguard.runner import validate_parameters
from app.scanners.repo_scan.secrets_scanner import scan as repo_scan

AWS = "AKIA" + "J7QZ3XW5NBHD2KLM"
GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
SLACK = "xoxb-" + "123456789012-" + "aB3dE5gH7jK9mN1pQ3sT5vX7"
NPM = "npm_" + "Xq8vL2mNp7ZkR4tYw9Bc3Df5Gh1Jk6Lm8NpR"
HF = "hf_" + "AbCdEfGhIjKlMnOpQrStUvWxYzAbCdEfGh"
SECRETS = (AWS, GH, SLACK, NPM, HF)


def _repo(tmp_path: Path) -> Path:
    (tmp_path / "config.py").write_text(f'AWS = "{AWS}"\nGH = "{GH}"\n', encoding="utf-8")
    (tmp_path / "chat.env").write_text(f"SLACK_TOKEN={SLACK}\nNPM={NPM}\n", encoding="utf-8")
    (tmp_path / "ml.yaml").write_text(f"hub: {HF}\n", encoding="utf-8")
    return tmp_path


def _codeguard(root: Path):
    return engine.run_scan(root, ["secrets"], intelligence=False, sbom=False)


def test_both_engines_report_credentials_from_many_providers(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    cg = {(f.path, f.extra["secret_rule"]) for f in _codeguard(root).findings}
    assert ("config.py", "aws-access-key-id") in cg and ("config.py", "github-pat") in cg
    assert ("chat.env", "slack-token") in cg and ("chat.env", "npm-access-token") in cg
    assert ("ml.yaml", "huggingface-token") in cg
    findings, warnings = repo_scan(root)
    rs = {(f.path, f.rule_id) for f in findings}
    assert ("config.py", "aws-access-key-id") in rs and ("config.py", "github-token") in rs
    assert ("chat.env", "slack-token") in rs and ("chat.env", "npm-token") in rs
    assert ("ml.yaml", "huggingface-token") in rs
    assert warnings == []


def test_existing_rule_ids_are_kept_and_new_rules_get_a_kv_prefix(tmp_path: Path) -> None:
    ids = {f.rule_id for f in _codeguard(_repo(tmp_path)).findings}
    assert {"CG-SEC-001", "CG-SEC-003", "CG-SEC-004"} <= ids
    assert "KV-huggingface-token" in ids


def test_a_gitleaksignore_entry_removes_one_finding_and_the_summary_says_so(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    (root / ".gitleaksignore").write_text("config.py:aws-access-key-id:1\n", encoding="utf-8")
    res = _codeguard(root)
    assert "CG-SEC-001" not in {f.rule_id for f in res.findings}
    assert "CG-SEC-003" in {f.rule_id for f in res.findings}
    notes = " ".join(w for s in res.statuses for w in s.warnings)
    assert "1 secret finding(s) were suppressed" in notes
    findings, warnings = repo_scan(root)
    assert "aws-access-key-id" not in {f.rule_id for f in findings}
    assert any("1 secret finding(s) suppressed" in w for w in warnings)


def test_inline_allow_and_malformed_ignore_lines(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    (root / "config.py").write_text(
        f'AWS = "{AWS}"  # kavach:allow\nGH = "{GH}"\n', encoding="utf-8"
    )
    (root / ".kavachignore").write_text("*\n", encoding="utf-8")
    res = _codeguard(root)
    ids = {f.rule_id for f in res.findings}
    assert "CG-SEC-001" not in ids and "CG-SEC-003" in ids and "CG-SEC-004" in ids
    assert any("ignore file" in w for s in res.statuses for w in s.warnings)


def test_decoded_findings_never_echo_the_encoded_text(tmp_path: Path) -> None:
    import base64

    encoded = base64.b64encode(GH.encode()).decode()
    (tmp_path / "secret.yaml").write_text(f"data:\n  token: {encoded}\n", encoding="utf-8")
    (f,) = _codeguard(tmp_path).findings
    assert f.extra["decoded_via"] == "base64" and f.line == 2
    blob = json.dumps(f.__dict__, default=str)
    assert encoded not in blob and GH not in blob


def test_no_output_contains_a_secret_value(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    res = _codeguard(root)
    blob = json.dumps([f.__dict__ for f in res.findings], default=str)
    blob += json.dumps([s.__dict__ for s in res.statuses], default=str)
    findings, warnings = repo_scan(root)
    blob += repr(findings) + repr(warnings)
    for secret in SECRETS:
        assert secret not in blob


def _log(*lines: str) -> str:
    return "\n".join(lines) + "\n"


def test_history_credential_removed_later_reports_commit_and_file_line() -> None:
    log = _log(
        "@@@CG-COMMIT bbbbbbbbbbbbbbbb\x1f2026-03-02T10:00:00+00:00\x1fdev\x1fdrop key",
        "diff --git a/app.py b/app.py",
        "--- a/app.py",
        "+++ b/app.py",
        "@@ -7,1 +6,0 @@",
        f'-key = "{GH}"',
        "@@@CG-COMMIT aaaaaaaaaaaaaaaa\x1f2026-03-01T10:00:00+00:00\x1fdev\x1fadd key",
        "diff --git a/app.py b/app.py",
        "--- /dev/null",
        "+++ b/app.py",
        "@@ -0,0 +7,1 @@",
        f'+key = "{GH}"',
    )
    res = gitlog.analyze(log)
    (f,) = [x for x in res.findings if x.rule_id == "CG-GIT-001"]
    assert f.extra["commit"].startswith("aaaa") and f.extra["file_line"] == "7"
    assert f.extra["removed_in_commit"].startswith("bbbb")
    suppressed = gitlog.analyze(log, ignore=_ignore("aaaaaaa:app.py:github-pat:7"))
    assert [
        x for x in suppressed.findings if x.rule_id == "CG-GIT-001"
    ] == [] and suppressed.ignored == 1
    assert GH not in json.dumps(f.__dict__, default=str)


def _ignore(line: str):
    from app.secretscan.ignore import IgnoreSet

    ig = IgnoreSet()
    assert ig._add(line, True) == ""
    return ig


@pytest.mark.parametrize(
    "bad", ["main; rm -rf /", "a b", "--all", "-p", "a..b", "^main", "", "x" * 300, "ref.lock"]
)
def test_since_ref_is_validated(bad: str) -> None:
    with pytest.raises(ValueError):
        gitlog.validate_since_ref(bad)
    if bad:
        errors = validate_parameters({"git_history_since": bad}, None)  # type: ignore[arg-type]
        assert any("git_history_since" in e for e in errors)


def test_since_ref_narrows_the_log_arguments() -> None:
    assert gitlog.log_args() == gitlog.LOG_ARGS
    assert gitlog.log_args("v1.2.0")[-1] == "^v1.2.0"
    assert gitlog.log_args("origin/main")[: len(gitlog.LOG_ARGS)] == gitlog.LOG_ARGS
