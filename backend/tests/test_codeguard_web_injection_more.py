"""Regex-from-input, e-mail header injection and prototype pollution across the languages that have a sink for them."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.codeguard.inventory import build_inventory
from app.codeguard.taint_lexical import analyze

CASES = [
    ("A.java", "regex_dos", "class A {\n  void f(HttpServletRequest request) {\n    Pattern p = Pattern.compile(request.getParameter(\"q\"));\n  }\n}\n"),
    ("A.java", "email_injection", "import javax.mail.*;\nclass A {\n  void f(HttpServletRequest request, MimeMessage m) throws Exception {\n    m.setSubject(request.getParameter(\"s\"));\n  }\n}\n"),
    ("a.php", "regex_dos", "<?php\nfunction f() {\n  $q = $_GET['q'];\n  preg_match($q, $text);\n}\n"),
    ("a.php", "email_injection", "<?php\nfunction f() {\n  $to = $_POST['to'];\n  mail($to, 'Hi', 'Body');\n}\n"),
    ("a.rb", "regex_dos", "def show\n  re = Regexp.new(params[:q])\n  re.match(x)\nend\n"),
]
QUIET = [
    ("A.java", "class A {\n  void f(HttpServletRequest request) {\n    Pattern p = Pattern.compile(Pattern.quote(request.getParameter(\"q\")));\n  }\n}\n"),
    ("a.php", "<?php\nfunction f() {\n  $q = $_GET['q'];\n  preg_match('/^[a-z]+$/', $q);\n}\n"),
]


@pytest.mark.parametrize(("name", "vuln", "code"), CASES, ids=[f"{n}:{v}" for n, v, _ in CASES])
def test_class_is_reported(tmp_path: Path, name: str, vuln: str, code: str) -> None:
    (tmp_path / name).write_text(code, encoding="utf-8")
    assert vuln in {f.extra["vuln_class"] for f in analyze(build_inventory(tmp_path).files)}


@pytest.mark.parametrize(("name", "code"), QUIET, ids=[n for n, _ in QUIET])
def test_safe_use_is_quiet(tmp_path: Path, name: str, code: str) -> None:
    (tmp_path / name).write_text(code, encoding="utf-8")
    assert not {f.extra["vuln_class"] for f in analyze(build_inventory(tmp_path).files)} & {"regex_dos", "email_injection"}


def test_python_regex_and_smtp_sinks(tmp_path: Path) -> None:
    from app.codeguard import engine

    code = ("import re, smtplib\nfrom flask import request\ndef s():\n    q = request.args.get('q')\n    re.compile(q)\n"
            "    ok = re.compile(re.escape(q))\n    srv = smtplib.SMTP('h')\n    srv.sendmail('a@b', request.args.get('to'), 'Subject: x')\n")
    (tmp_path / "app.py").write_text(code, encoding="utf-8")
    res = engine.run_scan(tmp_path, ["injection"], sbom=False, git_log=lambda: None)
    got = sorted((f.extra["vuln_class"], f.line) for f in res.findings if f.extra.get("vuln_class") in {"regex_dos", "email_injection"})
    assert got == [("email_injection", 8), ("regex_dos", 5)]


def test_token_header_fields_are_untrusted_input(tmp_path: Path) -> None:
    code = ("class P {\n  async validate(token: string) {\n    const [header] = this.parse(token);\n"
            "    const q = `select key from keys where id = '${header.kid}'`;\n    const row = await this.em.getConnection().execute(q);\n"
            "    const jwks = await this.httpClient.loadJSON(header.jku);\n    return decode(token, row.key);\n  }\n}\n")
    (tmp_path / "p.ts").write_text(code, encoding="utf-8")
    got = {f.extra["vuln_class"] for f in analyze(build_inventory(tmp_path).files)}
    assert {"sql_injection", "ssrf"} <= got
