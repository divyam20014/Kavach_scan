"""Regression tests for the whole-branch review of the secrets scanner."""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path

import pytest

from app.codeguard import engine, gitlog, inventory
from app.codeguard import secrets as cg_secrets
from app.codeguard.model import SourceFile
from app.scanners.repo_scan.secrets_scanner import scan as repo_scan
from app.secretscan.detect import scan_text
from app.secretscan.ignore import IgnoreSet

GH = "ghp_" + "NqVwXz3Lm8Rt5Yb2Hc7Jd9Kf4Gs6Pa1QeWuT"
AWS = "AKIA" + "J7QZ3XW5NBHD2KLM"


def _cg(path: str, text: str):
    return cg_secrets.analyze([SourceFile(path, "config", text, len(text))])[0]


def _blob(findings) -> str:
    return json.dumps([f.__dict__ for f in findings], default=str)


# ---- C1: no secret text in any output -------------------------------------------------------


def test_repo_scan_excerpt_shows_no_characters_of_a_short_password(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text('password = "Tr0ub4d0r"\n', encoding="utf-8")
    findings, _ = repo_scan(tmp_path)
    assert findings
    for f in findings:
        assert "Tr0u" not in f.redacted_excerpt and "4d0r" not in f.redacted_excerpt


def test_every_secret_on_a_line_is_masked_in_every_finding() -> None:
    text = f'k = ["{GH}", "{AWS}"]\nurl = "postgres://u:Zk29xQpL7v@h/db"; password = "Hv82kLw0Pq"\n'
    blob = _blob(_cg("a.py", text))
    for secret in (GH, AWS, "Zk29xQpL7v", "Hv82kLw0Pq"):
        assert secret not in blob


def test_an_encoded_copy_on_the_line_is_not_echoed() -> None:
    enc = base64.b64encode(f"token={GH}".encode()).decode()
    blob = _blob(_cg("a.json", json.dumps({"a": GH, "b": enc})))
    assert enc not in blob and GH not in blob


def test_the_tail_of_a_long_bounded_token_is_not_left_in_code() -> None:
    tail = "bWitsITvNsQ7Zk2Xw9Lm4Pe6Rt8Yu3"
    token = "Q" * 10 + "A1b2C3d4" * 80 + tail
    for line in (f"AWS_SESSION_TOKEN={token}", f"glc_{('A1b2C3d4' * 33)}{tail}"):
        blob = _blob(_cg("a.env", line + "\n"))
        assert tail not in blob


def test_other_engines_do_not_echo_credentials_from_newly_read_files(tmp_path: Path) -> None:
    (tmp_path / "notes.txt").write_text(
        "db = postgres://app:Zk29xQpL7v@db.internal/x\n", encoding="utf-8"
    )
    res = engine.run_scan(tmp_path, ["authentication", "secrets"], intelligence=False, sbom=False)
    assert "Zk29xQpL7v" not in _blob(res.findings)


# ---- C2: history ----------------------------------------------------------------------------


def _pem(n: int) -> list[str]:
    body = ["MIIEowIBAAKCAQEA" + chr(65 + n) * 40, "VTLw7onLRnrq0/IzW7yWR7QkrmBL" + str(n) * 8]
    return ["-----BEGIN RSA PRIVATE KEY-----", *body, "-----END RSA PRIVATE KEY-----"]


def test_two_different_keys_in_history_are_two_findings_and_the_deleted_one_is_reported() -> None:
    def commit(sha: str, *lines: str) -> list[str]:
        return [f"@@@CG-COMMIT {sha}\x1f2026-03-01T10:00:00+00:00\x1fdev\x1fm", *lines]

    log: list[str] = []
    log += commit(
        "c" * 16,
        "diff --git a/two.pem b/two.pem",
        "--- a/two.pem",
        "+++ /dev/null",
        "@@ -1,4 +0,0 @@",
        *["-" + x for x in _pem(2)],
    )
    log += commit(
        "b" * 16,
        "diff --git a/two.pem b/two.pem",
        "--- /dev/null",
        "+++ b/two.pem",
        "@@ -0,0 +1,4 @@",
        *["+" + x for x in _pem(2)],
    )
    log += commit(
        "a" * 16,
        "diff --git a/one.pem b/one.pem",
        "--- /dev/null",
        "+++ b/one.pem",
        "@@ -0,0 +1,4 @@",
        *["+" + x for x in _pem(1)],
    )
    res = gitlog.analyze("\n".join(log) + "\n", head_fingerprints=set())
    found = {f.path: f for f in res.findings if f.rule_id == "CG-GIT-001"}
    assert set(found) == {"one.pem", "two.pem"}
    assert found["two.pem"].extra["still_in_head"] == "false"


def test_header_only_history_hit_does_not_claim_removal_when_head_has_the_header() -> None:
    log = (
        "@@@CG-COMMIT " + "a" * 16 + "\x1f2026-03-01T10:00:00+00:00\x1fdev\x1fm\n"
        "diff --git a/k.pem b/k.pem\n--- /dev/null\n+++ b/k.pem\n@@ -0,0 +1,1 @@\n"
        "+-----BEGIN RSA PRIVATE KEY-----\n"
    )
    head = {cg_secrets.fingerprint("-----BEGIN RSA PRIVATE KEY-----")}
    (f,) = gitlog.analyze(log, head_fingerprints=head).findings
    assert f.extra["still_in_head"] == "true"


# ---- C3: formats the old scanners found -----------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "t = glpat-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N",
        "t = glpat-" + "a1B2c3D4e5F6g7H8i9J-",
        'k = "AIza' + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q-" + '"',
        'aws_secret_access_key = "Kq3vX9mT2LpZ8wRn5YbH1cDfG7jAeUs4OiN6xVt/"',
        'aws_secret_access_key = "Kq3vX9mT2LpZ8wRn5YbH1cDfG7jAeUs4OiN6xVt+"',
        "k = pk_live_" + "a1B2c3D4e5F6",
        "k = sk_live_" + "a1B2c3D4e5F6g7",
        "-----BEGIN ANY PRIVATE KEY-----",
    ],
)
def test_formats_the_previous_scanners_detected_are_still_detected(
    tmp_path: Path, line: str
) -> None:
    (tmp_path / "a.txt").write_text(line + "\n", encoding="utf-8")
    findings, _ = repo_scan(tmp_path)
    assert findings, line


# ---- I1 / I2: speed -------------------------------------------------------------------------


def test_keyword_repetition_lines_do_not_blow_up_generic_rules() -> None:
    line = ("PWD" * 1330) + "!"
    start = time.perf_counter()
    scan_text("settings/.env", (line + "\n") * 100)
    scan_text("a.py", ("datadog" * 570 + "!\n") * 20 + ("sk-" + "a" * 3990 + "\n") * 50)
    assert time.perf_counter() - start < 3


def test_many_findings_in_one_file_scale_linearly() -> None:
    text = "".join(f"password = 'Zk{i:06d}xQpL7v'\n" for i in range(6000))
    start = time.perf_counter()
    findings = _cg("a.py", text)
    assert len(findings) == 6000
    assert time.perf_counter() - start < 6


# ---- I3 / I4: nothing hidden, nothing skipped silently -------------------------------------


def test_non_ascii_text_does_not_shift_keyword_offsets() -> None:
    text = "İ" * 60 + "\nx = 1\n" + f"t = {GH}\n"
    assert [h.line for h in scan_text("a.py", text).hits] == [3]


def test_skipped_decoding_is_reported_by_the_repo_scan(tmp_path: Path) -> None:
    line = base64.b64encode(b"plain text value that is long enough to count " * 15).decode()
    token = base64.b64encode(GH.encode()).decode()
    (tmp_path / "big.yaml").write_text(
        (f"  k: {line}\n" * 120) + f"  t: {token}\n", encoding="utf-8"
    )
    _, warnings = repo_scan(tmp_path)
    assert any("decod" in w for w in warnings)


def test_the_twenty_per_line_decode_cap_and_long_decoded_lines_are_counted() -> None:
    runs = " ".join(
        base64.b64encode(f"value number {i} is plain text".encode()).decode() for i in range(25)
    )
    out = scan_text("a.yaml", runs + "\n")
    assert out.decode_skipped >= 5


def test_utf16_files_are_scanned_by_both_engines(tmp_path: Path) -> None:
    (tmp_path / "w.cfg").write_bytes(f"token = {GH}\n".encode("utf-16"))
    findings, _ = repo_scan(tmp_path)
    assert [f.path for f in findings] == ["w.cfg"]
    assert [
        f.path
        for f in engine.run_scan(tmp_path, ["secrets"], intelligence=False, sbom=False).findings
    ] == ["w.cfg"]


def test_history_long_lines_are_warned_and_keep_line_numbers_right() -> None:
    log = (
        "@@@CG-COMMIT " + "a" * 16 + "\x1f2026-03-01T10:00:00+00:00\x1fdev\x1fm\n"
        "diff --git a/a.py b/a.py\n--- /dev/null\n+++ b/a.py\n@@ -0,0 +1,3 @@\n"
        "+x\n+" + "y" * 4500 + f"\n+t = {GH}\n"
    )
    res = gitlog.analyze(log)
    (f,) = [x for x in res.findings if x.rule_id == "CG-GIT-001"]
    assert f.extra["file_line"] == "3"
    assert any("longer than" in w for w in res.warnings)


# ---- I5: ignore entries use the names users see ---------------------------------------------


def test_ignore_entries_accept_reported_names_and_unknown_ids_are_reported(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text(f"t = {GH}\n", encoding="utf-8")
    (tmp_path / ".gitleaksignore").write_text("a.py:github-token:1\n", encoding="utf-8")
    findings, warnings = repo_scan(tmp_path)
    assert findings == [] and any("suppressed" in w for w in warnings)
    (tmp_path / ".gitleaksignore").write_text("a.py:no-such-rule:1\n", encoding="utf-8")
    _, warnings = repo_scan(tmp_path)
    assert any("unknown rule" in w for w in warnings)
    ig = IgnoreSet()
    assert ig._add("a.py:KV-slack-app-token:1", False) == ""


def test_ignoring_the_specific_rule_does_not_resurface_a_generic_one(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text(f'access_token = "{GH}"\n', encoding="utf-8")
    (tmp_path / ".gitleaksignore").write_text("a.py:github-pat:1\n", encoding="utf-8")
    res = engine.run_scan(tmp_path, ["secrets"], intelligence=False, sbom=False)
    assert res.findings == []


# ---- I6: text files cannot push source out of the scan --------------------------------------


def test_loose_text_files_do_not_exhaust_the_source_budget(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(inventory, "MAX_TOTAL_BYTES", 40_000)
    (tmp_path / "data").mkdir()
    for i in range(8):
        (tmp_path / "data" / f"n{i}.txt").write_text("lorem ipsum " * 700, encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    inv = inventory.build_inventory(tmp_path)
    assert [f.path for f in inv.files] == ["src/app.py"]


# ---- I7: credentials in the newly read file types -------------------------------------------


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("deploy.sh", "export DB_PASSWORD=Xy7!qL2#mN9^pR4*aB\n"),
        ("creds.txt", "DB_PASSWORD=Xy7!qL2#mN9^pR4*aB\n"),
        (".netrc", "machine git.example.com login deploy password Xy7qL2mN9pR4aB\n"),
        (".pgpass", "db.internal:5432:main:app:Xy7qL2mN9pR4aB\n"),
        (".env", "\ufeffDB_PASSWORD=Xy7!qL2#mN9^pR4*aB\n"),
    ],
)
def test_credentials_in_shell_text_netrc_pgpass_and_bom_files(
    tmp_path: Path, name: str, text: str
) -> None:
    (tmp_path / name).write_text(text, encoding="utf-8")
    res = engine.run_scan(tmp_path, ["secrets"], intelligence=False, sbom=False)
    assert [f.path for f in res.findings] == [name]


# ---- I8 / I9 --------------------------------------------------------------------------------


def test_one_credential_is_one_finding() -> None:
    url = f"https://x.io/cb?next=%2Fhome&token={GH}\n"
    assert len(scan_text("a.txt", url).hits) == 1


def test_repo_scan_reports_a_generic_assignment_once(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text('secret_key = "Xq8vL2mNp7ZkR4tYw9Bc"\n', encoding="utf-8")
    findings, _ = repo_scan(tmp_path)
    assert len({f.fingerprint_key for f in findings}) == len(findings) == 1


def test_repo_scan_downgrades_test_and_docs_paths(tmp_path: Path) -> None:
    for d in ("src", "tests", "docs"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "a.py").write_text(f"t = {GH}\n", encoding="utf-8")
    sev = {f.path.replace("\\", "/"): f.severity.value for f in repo_scan(tmp_path)[0]}
    assert sev["src/a.py"] == "high" and sev["tests/a.py"] != "high" and sev["docs/a.py"] != "high"
