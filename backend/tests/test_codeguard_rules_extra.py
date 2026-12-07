"""The 2026.12.1 additions: session, one-time-code, access-control, crypto, IaC and API rules."""

from __future__ import annotations

import re
import time
from pathlib import Path

import pytest

from app.codeguard import engine
from app.codeguard.inventory import build_inventory
from app.codeguard.rules import (
    CATALOG_VERSION,
    REDOS_SHAPE,
    RULES,
    run_lab,
    run_rules,
    scan_snippet,
)
from app.codeguard.rules_extra import EXTRA_RULES

NEW_IDS = {r.id for r in EXTRA_RULES}


def test_catalog_has_the_new_rules_with_unique_ids_and_a_bumped_version() -> None:
    ids = [r.id for r in RULES]
    assert len(ids) == len(set(ids))
    assert NEW_IDS <= set(ids) and len(EXTRA_RULES) >= 25
    assert CATALOG_VERSION.startswith("2026.12.")


def test_every_new_rule_passes_its_own_fixtures_through_the_real_engine() -> None:
    results = [r for r in run_lab(EXTRA_RULES)]
    assert [(r.rule_id, r.failures) for r in results if not r.passed] == []
    assert all(r.fixtures >= 3 for r in results)


def test_new_rules_are_mapped_cwe_owasp_and_never_claim_confirmed() -> None:
    for r in EXTRA_RULES:
        assert r.cwe and r.owasp and r.remediation, r.id
        assert r.confidence in ("probable", "potential", "needs_review"), r.id
        # rules that infer a missing control from absent code must say so
        if r.unless_file and r.category in ("authentication", "authorization"):
            assert r.confidence == "needs_review", r.id


def test_new_patterns_are_not_redos_shaped_and_stay_fast_on_hostile_lines() -> None:
    hostile = [
        "a" * 5000,
        "password = " + "(" * 400,
        "otp_code " + "=" * 1500,
        "x = '" + "A1" * 1200,
        "log.info(" + "password, " * 300 + ")",
        '{"Action": ' + "[" * 300,
        "from_port = " + "2" * 2000,
    ]
    for r in EXTRA_RULES:
        for pat in (r.pattern, r.unless, r.require_file, r.unless_file, r.files):
            if not pat:
                continue
            assert not REDOS_SHAPE.search(pat), (r.id, pat)
            rx = re.compile(pat, re.M)
            started = time.perf_counter()
            for line in hostile:
                rx.search(line)
            assert time.perf_counter() - started < 1.0, (r.id, pat)


REPO = {
    "app/login.php": "<?php\n$_SESSION['user_id'] = $row['id'];\n",
    "app/auth.py": (
        "import hashlib\n"
        "from flask import request\n"
        "iv = b'0123456789abcdef'\n"
        "def verify(otp_code, stored):\n"
        "    return otp_code == stored\n"
        "def tenant():\n"
        "    return request.args.get('tenant_id')\n"
    ),
    "app/views.py": "def show(request):\n    return Invoice.objects.get(pk=request.GET['id'])\n",
    "infra/main.tf": 'resource "aws_s3_bucket_acl" "a" {\n  acl = "public-read"\n}\n',
    "Dockerfile": "FROM python:3.12\nRUN curl -sSL https://example.test/i.sh | sh\n",
    "settings.py": "SESSION_COOKIE_SECURE = False\nSECURE_SSL_REDIRECT = False\n",
}
EXPECTED = {
    "CG-SESS-001",
    "CG-CRYPTO-004",
    "CG-OTP-001",
    "CG-OTP-002",
    "CG-AUTHZ-001",
    "CG-AUTHZ-002",
    "CG-CFG-012",
    "CG-CFG-017",
    "CG-SESS-002",
    "CG-CFG-016",
}


@pytest.fixture
def repo_dir(tmp_path: Path) -> Path:
    for rel, text in REPO.items():
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return tmp_path


def test_a_realistic_tree_triggers_the_expected_new_rules_through_the_full_engine(
    repo_dir: Path,
) -> None:
    result = engine.run_scan(repo_dir, list(engine.ALL_ENGINES), checkpoint=lambda: None)
    fired = {f.rule_id for f in result.findings}
    assert EXPECTED <= fired, EXPECTED - fired
    # rules in the authorization category run under the authorization engine
    by_rule = {f.rule_id: f for f in result.findings}
    assert by_rule["CG-AUTHZ-001"].engine in ("authorization", "sast")
    assert result.failed_engines == []
    assert all(f.confidence != "confirmed" for f in result.findings)


def test_the_same_tree_fixed_is_quiet(tmp_path: Path) -> None:
    fixed = {
        "app/login.php": "<?php\nsession_regenerate_id(true);\n$_SESSION['user_id'] = $row['id'];\n",
        "app/auth.py": (
            "import os\n"
            "iv = os.urandom(16)\n"
            "def verify(otp_code, stored, attempts, expires_at, now):\n"
            "    return attempts < 5 and now < expires_at and otp_code == stored\n"
        ),
        "app/views.py": "def show(request):\n    return Invoice.objects.get(pk=request.GET['id'], owner=request.user)\n",
        "infra/main.tf": 'resource "aws_s3_bucket_acl" "a" {\n  acl = "private"\n}\n',
        "Dockerfile": "FROM python:3.12\nRUN curl -sSLo /tmp/i.sh https://example.test/i.sh && sha256sum -c i.sha && sh /tmp/i.sh\n",
        "settings.py": "SESSION_COOKIE_SECURE = True\nSECURE_SSL_REDIRECT = True\n",
    }
    for rel, text in fixed.items():
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    inv = build_inventory(tmp_path)
    findings, _ = run_rules(inv.files, EXTRA_RULES)
    assert [(f.rule_id, f.path, f.line) for f in findings] == []


def test_findings_in_test_directories_are_not_reported() -> None:
    hits = scan_snippet("tests/test_login.py", "iv = b'0123456789abcdef'\n", EXTRA_RULES)
    assert hits == []
    assert scan_snippet("app/login.py", "iv = b'0123456789abcdef'\n", EXTRA_RULES)


def test_enum_style_names_and_ec_keys_are_not_flagged_as_weak_crypto() -> None:
    # regressions found when the rules were run against third-party code
    assert (
        scan_snippet("a.py", 'NONCE: "OCSPNonce"\nOID.NONCE = "OCSPNonceValue"\n', EXTRA_RULES)
        == []
    )
    assert (
        scan_snippet("a.py", "class P521(EllipticCurve):\n    key_size = 512\n", EXTRA_RULES) == []
    )
    assert scan_snippet("a.py", "name = Field(default=None, min_length=1)\n", EXTRA_RULES) == []
