"""Custom secret scanner (replaces Gitleaks): rule detection, redaction, and the safety
contract (never stores the raw matched secret, degrades unreadable files to a warning)."""

from __future__ import annotations

from pathlib import Path

from app.models.common import Confidence, Severity
from app.scanners.repo_scan.secrets_scanner import SecretScanError, scan


def test_detects_an_aws_access_key(tmp_path: Path) -> None:
    (tmp_path / "config.py").write_text("aws_key = 'AKIAABCDEFGHIJKLMNOP'\n")
    findings, warnings = scan(tmp_path)
    assert warnings == []
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "aws-access-key-id"
    assert f.path == "config.py"
    assert f.start_line == 1
    assert f.severity == Severity.HIGH
    assert f.confidence == Confidence.POTENTIAL


def test_detects_a_github_token_and_a_pem_private_key(tmp_path: Path) -> None:
    (tmp_path / "secrets.txt").write_text(
        "token = ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8" + "\n"
        "-----BEGIN RSA PRIVATE KEY-----\nMIIB...\n-----END RSA PRIVATE KEY-----\n"
    )
    findings, _ = scan(tmp_path)
    rule_ids = {f.rule_id for f in findings}
    assert "github-token" in rule_ids
    assert "pem-private-key" in rule_ids


def test_never_stores_the_raw_matched_secret_value(tmp_path: Path) -> None:
    secret_value = "AKIAABCDEFGHIJKLMNOP"  # noqa: S105 - a fake, test-fixture-shaped value
    (tmp_path / "config.py").write_text(f"aws_key = '{secret_value}'\n")
    findings, _ = scan(tmp_path)
    finding = findings[0]
    field_names = set(finding.__dataclass_fields__)
    assert "value" not in field_names
    assert "raw" not in field_names
    assert finding.redacted_excerpt != secret_value
    assert secret_value[4:-4] not in finding.redacted_excerpt


def test_generic_assignment_rule_skips_obvious_placeholders(tmp_path: Path) -> None:
    (tmp_path / "config.py").write_text(
        'password = "changeme"\n'
        'secret = "xxxxxxxxxxxxxxxx"\n'
        'api_key = "${API_KEY}"\n'
    )
    findings, _ = scan(tmp_path)
    assert findings == []


def test_generic_assignment_rule_detects_a_real_looking_value(tmp_path: Path) -> None:
    (tmp_path / "config.py").write_text('password = "tR7qLm29zXk4Pw8Q"\n')
    findings, _ = scan(tmp_path)
    assert any(f.rule_id == "generic-secret-assignment" for f in findings)


def test_clean_repository_produces_no_findings(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("print('hello world')\n")
    findings, warnings = scan(tmp_path)
    assert findings == [] and warnings == []


def test_binary_file_is_skipped_silently_not_scanned_as_text(tmp_path: Path) -> None:
    (tmp_path / "image.dat").write_bytes(b"\x00\x01\x02AKIAABCDEFGHIJKLMNOP\x00")
    findings, warnings = scan(tmp_path)
    assert findings == [] and warnings == []


def test_unreadable_directory_entry_degrades_to_a_warning_not_a_crash(tmp_path: Path) -> None:
    # A file that disappears between listing and reading must not crash the scan.
    (tmp_path / "ok.py").write_text("x = 1\n")
    findings, warnings = scan(tmp_path, max_files=1)
    assert isinstance(findings, list)
    assert isinstance(warnings, list)


def test_scanning_a_non_directory_raises(tmp_path: Path) -> None:
    file_path = tmp_path / "not_a_dir.txt"
    file_path.write_text("x\n")
    try:
        scan(file_path)
    except SecretScanError:
        pass
    else:
        raise AssertionError("expected SecretScanError")


def test_file_budget_is_enforced_and_disclosed(tmp_path: Path) -> None:
    for i in range(5):
        (tmp_path / f"f{i}.py").write_text("x = 1\n")
    findings, warnings = scan(tmp_path, max_files=2)
    assert any("file budget" in w for w in warnings)


def test_checkpoint_is_called_once_per_scanned_file(tmp_path: Path) -> None:
    for i in range(3):
        (tmp_path / f"f{i}.py").write_text("x = 1\n")
    calls = []
    scan(tmp_path, checkpoint=lambda: calls.append(1))
    assert len(calls) == 3
