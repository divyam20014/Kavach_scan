"""The detection core: keyword prefilter, value gates, PEM blocks, long-line handling."""

from __future__ import annotations

import dataclasses
import re
import time

from app.secretscan.detect import Hit, scan_text
from app.secretscan.rules import RULES

AWS = "AKIA" + "J7QZ3XW5NBHD2KLM"
GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
BODY = "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\nVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK\n"


def hits(path: str, text: str) -> list[Hit]:
    return scan_text(path, text).hits


def test_detects_with_line_and_column_and_withholds_the_value_from_repr() -> None:
    (h,) = hits("app/config.py", f'x = 1\naws_key = "{AWS}"\n')
    assert (h.rule_id, h.legacy_id, h.line, h.column, h.length) == (
        "aws-access-key-id",
        "CG-SEC-001",
        2,
        12,
        20,
    )
    assert h.value == AWS and AWS not in repr(h)


def test_a_rule_is_not_tried_on_text_without_its_keyword() -> None:
    rule = next(r for r in RULES if r.id == "github-pat")

    class Spy:
        def __init__(self, rx: re.Pattern[str]) -> None:
            self.rx, self.calls, self.groups = rx, 0, rx.groups

        def finditer(self, s: str):  # noqa: ANN202
            self.calls += 1
            return self.rx.finditer(s)

    spy = Spy(rule.regex)
    spied = dataclasses.replace(rule, regex=spy)  # type: ignore[arg-type]
    scan_text("a.py", "nothing to see here\nx = 2\n", [spied])
    assert spy.calls == 0
    assert [h.value for h in scan_text("a.py", f"t = {GH}\n", [spied]).hits] == [GH]
    assert spy.calls == 1


def test_placeholders_documentation_examples_and_fills_are_not_findings() -> None:
    lines = [
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
        "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "AWS_ACCESS_KEY_ID=AKIAXXXXXXXXXXXXXXXX",
        "GITHUB_TOKEN=${GITHUB_TOKEN}",
        'password = "changeme"',
        'api_key = "your-api-key-here"',
        "secret = os.environ['APP_SECRET']",
        'token: "<your-token>"',
    ]
    for line in lines:
        assert hits("config/app.yml", line + "\n") == [], line


PEM = f"-----BEGIN RSA PRIVATE KEY-----\n{BODY}-----END RSA PRIVATE KEY-----\n"


def test_full_pem_block_is_one_probable_finding_on_the_header_line() -> None:
    (h,) = hits("deploy/id_rsa", "# deploy key\n" + PEM)
    assert (h.rule_id, h.line, h.confidence, h.legacy_id) == (
        "private-key-block",
        2,
        "probable",
        "CG-SEC-007",
    )
    assert h.severity == "critical"


def test_pem_block_with_crlf_indented_in_yaml_and_inside_a_json_string() -> None:
    crlf = PEM.replace("\n", "\r\n")
    assert [(h.rule_id, h.line) for h in hits("k.pem", crlf)] == [("private-key-block", 1)]
    yaml = "key: |\n" + "".join("  " + ln + "\n" for ln in PEM.splitlines())
    assert [(h.rule_id, h.line) for h in hits("c.yml", yaml)] == [("private-key-block", 2)]
    escaped = '{"private_key": "' + PEM.replace("\n", "\\n") + '"}\n'
    assert [h.rule_id for h in hits("sa.json", escaped)] == ["private-key-block"]


def test_header_only_is_potential_and_public_material_is_never_a_finding() -> None:
    (h,) = hits("keys/deploy.pem", "-----BEGIN RSA PRIVATE KEY-----\n")
    assert (h.rule_id, h.confidence) == ("private-key", "potential")
    assert hits("p.pem", "-----BEGIN PUBLIC KEY-----\n" + BODY + "-----END PUBLIC KEY-----\n") == []
    assert (
        hits("c.crt", "-----BEGIN CERTIFICATE-----\n" + BODY + "-----END CERTIFICATE-----\n") == []
    )


def test_test_and_fixture_paths_are_downgraded_not_dropped() -> None:
    (h,) = hits("tests/fixtures/creds.py", f'k = "{AWS}"\n')
    assert (h.severity, h.confidence) == ("medium", "needs_review")


def test_dotenv_generic_password_is_probable() -> None:
    (h,) = hits("settings/db.env", "DB_PASSWORD=Xy7!qL2#mN9^pR4*aB\n")
    assert h.rule_id == "generic-password-unquoted" and h.confidence == "probable"
    assert hits("app/views.py", "password = request.form_value\n") == []


def test_overlong_lines_are_skipped_and_counted_not_silently_dropped() -> None:
    out = scan_text("bundle.js", "x=1;" * 1500 + f'"{AWS}"\nkey = "{AWS}"\n', max_line_chars=4000)
    assert out.skipped_long_lines == 1
    assert [h.line for h in out.hits] == [2]


def test_hostile_input_finishes_quickly() -> None:
    for text in (
        "a" * 2_000_000,
        "=" * 1_000_000,
        "-----BEGIN PRIVATE KEY-----" * 4000,
        ("AKIA " * 20000),
        "\n" * 500_000,
    ):
        start = time.perf_counter()
        scan_text("x.txt", text)
        assert time.perf_counter() - start < 5, text[:12]


def test_ordinary_code_scans_fast() -> None:
    line = (
        "    result = compute_total(items, tax_rate=0.2) + shipping_cost(order, region)  # note\n"
    )
    text = line * 2000
    start = time.perf_counter()
    for _ in range(300):  # about 50 MB; guards against order-of-magnitude regressions
        scan_text("src/module.py", text)
    assert time.perf_counter() - start < 25
