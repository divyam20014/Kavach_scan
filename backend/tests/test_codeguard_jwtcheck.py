"""JWT 'none' algorithm accepted by a custom validator."""

from __future__ import annotations

from app.codeguard import jwtcheck
from app.codeguard.model import SourceFile


def _run(lang: str, code: str):  # type: ignore[no-untyped-def]
    return jwtcheck.analyze([SourceFile(f"a.{ {'typescript': 'ts', 'python': 'py', 'java': 'java'}[lang] }", lang, code, len(code))])


def test_branch_that_returns_the_payload_is_reported() -> None:
    code = ("// jwt validator\nasync validateToken(token: string) {\n  const [header, payload] = this.parse(token);\n"
            "  if (header.alg === 'none') {\n    return payload;\n  }\n  return decode(token, key);\n}\n")
    assert [f.line for f in _run("typescript", code)] == [4]


def test_branch_that_rejects_is_a_safe_check() -> None:
    code = ("// jwt\nfunction v(token) {\n  const header = parse(token);\n  if (header.alg === 'none') {\n    throw new Error('unsigned token');\n  }\n"
            "  if (header.alg == 'none') return null;\n  return jwt.verify(token, key);\n}\n")
    assert _run("typescript", code) == []


def test_python_and_not_equal_forms() -> None:
    py = "# jwt\ndef check(token):\n    header = jwt.get_unverified_header(token)\n    if header['alg'] == 'none':\n        return jwt.decode(token, options={'verify_signature': False})\n    return 1\n"
    assert [f.line for f in _run("python", py)] == [4]
    neq = "// jwt\nfunction v(token) {\n  const header = parse(token);\n  if (header.alg !== 'none') {\n    return verify(token);\n  }\n  return 1;\n}\n"
    assert _run("typescript", neq) == []
