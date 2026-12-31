from pathlib import Path

import pytest

from app.ruleengine import grammar
from app.ruleengine.match import Budget, prepare
from app.ruleengine.rules import RuleFileError, check_fixtures, evaluate, load_pack, load_rules

HEAD = """rules:
  - id: demo-rule
    message: Demo finding.
    severity: high
    confidence: probable
    languages: [python]
"""
FIX = """    fixtures:
      positive: ["f(a)"]
      negative: ["g(a)"]
"""


def one(body: str, fixtures: str = FIX):
    return load_rules(HEAD + body + fixtures)[0]


def hits(rule, code: str, lang: str = "python") -> list[int]:
    src = prepare(code)
    tree = grammar.parse(lang, src)
    return [m.start_line for m in evaluate(rule, lang, tree, src, Budget())]


def test_pattern_either_fires_on_both_forms() -> None:
    r = one("    pattern-either:\n      - pattern: f($X)\n      - pattern: h($X)\n")
    assert hits(r, "f(1)\nh(2)\ng(3)\n") == [1, 2]


def test_pattern_not_excludes_the_same_range() -> None:
    r = one('    patterns:\n      - pattern: f($X)\n      - pattern-not: f("safe")\n')
    assert hits(r, 'f(a)\nf("safe")\n') == [1]


def test_pattern_inside_and_not_inside() -> None:
    inside = one(
        "    patterns:\n      - pattern: f($X)\n"
        "      - pattern-inside: |\n          def $F(...):\n              ...\n"
    )
    assert hits(inside, "f(1)\ndef a():\n    f(2)\n") == [3]
    outside = one(
        "    patterns:\n      - pattern: f($X)\n"
        "      - pattern-not-inside: |\n          def $F(...):\n              ...\n"
    )
    assert hits(outside, "f(1)\ndef a():\n    f(2)\n") == [1]


def test_metavariable_regex_and_comparison() -> None:
    rx = one(
        "    patterns:\n      - pattern: hashlib.$A($D)\n"
        "      - metavariable-regex:\n          metavariable: $A\n          regex: ^(md5|sha1)$\n"
    )
    assert hits(rx, "hashlib.md5(x)\nhashlib.sha256(x)\n") == [1]
    cmp = one(
        "    patterns:\n      - pattern: f($X)\n"
        '      - metavariable-comparison:\n          metavariable: $X\n          comparison: $X == "a"\n'
    )
    assert hits(cmp, 'f("a")\nf("b")\n') == [1]


def test_unknown_key_names_the_key_and_rule() -> None:
    with pytest.raises(RuleFileError, match=r"demo-rule.*patern"):
        one("    patern: f($X)\n")


def test_unparsable_pattern_names_the_language() -> None:
    with pytest.raises(RuleFileError, match="python"):
        one("    pattern: f(\n")


def test_regex_on_unbound_metavariable_is_refused() -> None:
    with pytest.raises(RuleFileError, match="NOPE"):
        one(
            "    patterns:\n      - pattern: f($X)\n"
            "      - metavariable-regex:\n          metavariable: $NOPE\n          regex: a\n"
        )


def test_nested_quantifier_regex_is_refused() -> None:
    with pytest.raises(RuleFileError, match="regex"):
        one(
            "    patterns:\n      - pattern: f($X)\n"
            "      - metavariable-regex:\n          metavariable: $X\n          regex: (a+)+$\n"
        )


def test_fixtures_are_required() -> None:
    with pytest.raises(RuleFileError, match="fixtures"):
        load_rules(HEAD + "    pattern: f($X)\n")


def test_check_fixtures_reports_a_negative_that_matches() -> None:
    r = one(
        "    pattern: f($X)\n",
        '    fixtures:\n      positive: ["f(a)"]\n      negative: ["f(b)"]\n',
    )
    assert any("negative" in p for p in check_fixtures(r))
    assert check_fixtures(one("    pattern: f($X)\n")) == []


def test_duplicate_ids_in_a_pack_raise(tmp_path: Path) -> None:
    body = HEAD + "    pattern: f($X)\n" + FIX
    (tmp_path / "a.yaml").write_text(body, encoding="utf-8")
    (tmp_path / "b.yaml").write_text(body, encoding="utf-8")
    with pytest.raises(RuleFileError, match="duplicate"):
        load_pack(tmp_path)


def test_severity_and_metadata_are_validated() -> None:
    with pytest.raises(RuleFileError, match="severity"):
        load_rules((HEAD + "    pattern: f($X)\n" + FIX).replace("high", "scary"))
    r = one("    pattern: f($X)\n    metadata:\n      cwe: [89, CWE-78]\n      owasp: [A03]\n")
    assert r.cwe == (89, 78) and r.owasp == ("A03",)


def test_taint_rule_loads() -> None:
    r = one(
        "    mode: taint\n    pattern-sources:\n      - pattern: src()\n"
        "    pattern-sinks:\n      - pattern: sink($X)\n"
    )
    assert r.mode == "taint" and r.taint is not None


def test_javascript_rule_applies_to_typescript() -> None:
    r = load_rules(
        HEAD.replace("python", "javascript") + "    pattern: f($X)\n"
        '    fixtures:\n      positive: ["f(a)"]\n      negative: ["g(a)"]\n'
    )[0]
    assert hits(r, "f(a as string)\n", "typescript") == [1]
