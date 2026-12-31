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


def test_literal_credentials_handed_to_client_apis_are_found() -> None:
    text = """
public class C {
    HttpRequest a() { headers.setBearerAuth("training-token-0001"); return null; }
    Properties b() { properties.setProperty("password", "training-archive-003"); return properties; }
    Config c() { return new Config().withApiKey("training-api-key-004"); }
    PasswordAuthentication d() { char[] password = "training-password-002".toCharArray(); return null; }
    String e() { String bearer = "Bearer training-shipment-token-001"; return bearer; }
    private String legacyToken() {
        return "training-reconciliation-005";
    }
}
"""
    findings = scan("src/Client.java", text)
    lines = sorted({f.line for f in findings})
    assert lines == [3, 4, 5, 6, 7, 9]
    blob = json.dumps([f.__dict__ for f in findings], default=str)
    assert "training-" not in blob


def test_client_api_credentials_that_are_not_secrets_are_ignored() -> None:
    text = """
public class C {
    String a() { labels.setPassword("Enter your password"); return null; }
    String b() { props.setProperty("password", System.getenv("PW")); return null; }
    String c() { return new Config().withApiKey(System.getenv("KEY")); }
    String d() { props.setProperty("password", "changeme"); return null; }
    String label() { return "Password"; }
}
"""
    assert scan("src/Client.java", text) == []


# --- Phase 3 / Task 1: close the seeded-benchmark gaps -------------------------------------------------

def test_inventory_reads_key_and_certificate_files(tmp_path) -> None:
    from app.codeguard.inventory import build_inventory

    (tmp_path / "keys").mkdir()
    (tmp_path / "keys" / "deploy.pem").write_text("-----BEGIN RSA PRIVATE KEY-----\nMIIB\n", encoding="utf-8")
    (tmp_path / "keys" / "server.key").write_text("-----BEGIN PRIVATE KEY-----\nMIIB\n", encoding="utf-8")
    (tmp_path / "keys" / "ca.crt").write_text("-----BEGIN CERTIFICATE-----\nMIIB\n", encoding="utf-8")
    inv = build_inventory(tmp_path)
    paths = {f.path for f in inv.config_files}
    assert {"keys/deploy.pem", "keys/server.key", "keys/ca.crt"} <= paths
    findings = analyze(inv.config_files)[0]
    assert {f.path for f in findings} == {"keys/deploy.pem", "keys/server.key"}


def test_unquoted_random_password_in_a_dotenv_file() -> None:
    findings = scan("settings/db.env", "DB_PASSWORD=Xy7!qL2#mN9^pR4*aB\n")
    assert [f.rule_id for f in findings] == ["CG-SEC-014"]
    assert findings[0].confidence == "probable"


def test_unquoted_password_placeholders_and_code_are_not_findings() -> None:
    for text in ("DB_PASSWORD=changeme\n", "DB_PASSWORD=${DB_PASSWORD}\n", "PASSWORD=\n", "password: secret\n"):
        assert scan("settings/db.env", text) == [], text
    # unquoted form applies only to configuration files, never to code
    assert scan("app/views.py", "password = request.form_value\n") == []


def test_repeated_character_fills_are_placeholders() -> None:
    for value in ("AKIA" + "X" * 16, "AKIA" + "0" * 16):
        assert scan("aws/.env", f"AWS_ACCESS_KEY_ID={value}\n") == [], value
