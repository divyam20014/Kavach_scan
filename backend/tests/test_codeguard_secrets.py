"""Secret detection: detects real-looking credentials, ignores placeholders, never leaks values."""

from __future__ import annotations

import json

from app.codeguard.model import SourceFile
from app.codeguard.secrets import analyze, shannon

# built at runtime so this test file itself is not a literal credential
AWS = "AKIA" + "IOSFODNN7EXAMPLQ"
GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
STRIPE = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"


def scan(path: str, text: str):
    return analyze([SourceFile(path, "config" if not path.endswith(".py") else "python", text, len(text))])[0]


def test_detects_provider_keys_and_never_stores_values() -> None:
    text = f'aws_key = "{AWS}"\ngh = "{GH}"\nstripe = "{STRIPE}"\n'
    findings = scan("app/config.py", text)
    kinds = {f.extra["secret_kind"] for f in findings}
    assert {"AWS access key id", "GitHub token", "Stripe live key"} <= kinds
    blob = json.dumps([f.__dict__ for f in findings], default=str)
    for secret in (AWS, GH, STRIPE):
        assert secret not in blob
    assert all("[REDACTED]" in f.code for f in findings)


def test_private_key_block() -> None:
    findings = scan("deploy/key.pem", "-----BEGIN RSA PRIVATE KEY-----\nMIIB...\n-----END RSA PRIVATE KEY-----\n")
    assert findings and findings[0].severity == "critical"


def test_hardcoded_password_and_connection_string() -> None:
    findings = scan("settings.py", 'DB_PASSWORD = "Tr0ub4dor&3xyz"\nURL = "postgres://app:s3cr3tPass99@db.internal:5432/x"\n')
    assert {f.rule_id for f in findings} >= {"CG-SEC-014", "CG-SEC-009"}


def test_placeholders_env_reads_and_low_entropy_are_ignored() -> None:
    text = (
        'password = "changeme"\n'
        'api_key = os.environ["API_KEY"]\n'
        'secret_key = "<your-secret-key>"\n'
        'token = "${TOKEN}"\n'
        'password = "password"\n'
        'api_key = "xxxxxxxxxxxxxxxxxxxx"\n'
        'jwt_secret = process.env.JWT_SECRET\n'
    )
    assert scan("app.py", text) == []


def test_test_paths_are_downgraded_not_dropped() -> None:
    findings = scan("tests/test_x.py", f'key = "{AWS}"\n')
    assert findings and findings[0].confidence == "needs_review" and findings[0].severity != "high"


def test_duplicate_credentials_are_correlated_by_fingerprint() -> None:
    files = [SourceFile("a.py", "python", f'k = "{AWS}"\n', 10), SourceFile("b.py", "python", f'k = "{AWS}"\n', 10)]
    findings, fps = analyze(files)
    assert len(findings) == 2 and all(f.extra["duplicate_locations"] == "2" for f in findings)
    assert len(fps) == 1


def test_entropy_helper() -> None:
    assert shannon("aaaa") == 0 and shannon("a1B2c3D4") > 2.5
