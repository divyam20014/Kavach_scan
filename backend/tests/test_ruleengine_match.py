import time

import pytest

from app.ruleengine import grammar
from app.ruleengine.match import Budget, BudgetExceeded, find, prepare
from app.ruleengine.pattern import PatternError, compile_pattern


def run(lang: str, pat: str, code: str, budget: Budget | None = None):
    src = prepare(code)
    tree = grammar.parse(lang, src)
    return find(compile_pattern(lang, pat), tree, src, budget or Budget())


def test_metavariable_binds_and_literal_must_equal() -> None:
    ms = run("python", "f($X)", "f(1)\ng(1)\n")
    assert [m.bindings["X"] for m in ms] == ["1"] and ms[0].start_line == 1


def test_same_metavariable_must_bind_equal_text() -> None:
    assert len(run("python", "$X = $X", "a = a\n")) == 1
    assert run("python", "$X = $X", "a = b\n") == []


def test_ellipsis_in_arguments() -> None:
    code = "f()\nf(1)\nf(1, 2, k=3)\n"
    assert len(run("python", "f(...)", code)) == 3
    ms = run("python", "f($A, ...)", code)
    assert [m.bindings["A"] for m in ms] == ["1", "1"]


def test_attribute_receiver_binds_whole_expression() -> None:
    ms = run("python", "$OBJ.query($Q)", 'db.query("x")\nself.db.query(q)\n')
    assert [m.bindings["OBJ"] for m in ms] == ["db", "self.db"]


def test_statement_ellipsis_over_a_block() -> None:
    code = "with open(p) as h:\n    a = 1\n    b = 2\n    c = 3\n"
    assert len(run("python", "with open($F) as $H:\n    ...", code)) == 1


def test_literal_pattern_matches_only_that_literal() -> None:
    assert len(run("python", 'eval("abc")', 'eval("abc")\neval("abd")\n')) == 1


def test_formatting_and_comments_do_not_matter() -> None:
    assert len(run("python", "f(1, 2)", "f(  1 ,  # c\n 2 )\n")) == 1


def test_operator_is_part_of_the_match() -> None:
    assert len(run("python", "$A == $B", "a == b\na != b\n")) == 1


def test_javascript_member_assignment() -> None:
    ms = run("javascript", "$X.innerHTML = $Y", "el.innerHTML = s\ndocument.body.innerHTML = s\n")
    assert len(ms) == 2


def test_typescript_type_syntax_does_not_stop_a_match() -> None:
    assert len(run("typescript", "f($X)", "f(x as string)\n")) == 1


def test_js_spread_in_target_is_ordinary() -> None:
    assert len(run("javascript", "f($X)", "f(...args)\n")) == 1


def test_object_literal_pattern_in_parentheses() -> None:
    ms = run("javascript", "({..., a: $X, ...})", "f({b: 0, a: 1, c: 2})\nf({b: 0})\n")
    assert [m.bindings["X"] for m in ms] == ["1"]


def test_bad_pattern_is_refused() -> None:
    with pytest.raises(PatternError):
        compile_pattern("python", "f(")


def test_deep_nesting_hits_the_budget_without_recursion_error() -> None:
    code = "a(" * 20000 + "1" + ")" * 20000 + "\n"
    t0 = time.monotonic()
    with pytest.raises(BudgetExceeded):
        run("python", "a($X)", code, Budget(max_nodes=10_000))
    assert time.monotonic() - t0 < 5


def test_huge_argument_list_hits_the_budget() -> None:
    code = "f(" + ",".join(["1"] * 50000) + ")\n"
    with pytest.raises(BudgetExceeded):
        run("python", "f(...)", code, Budget(max_nodes=10_000))


def test_bom_and_non_ascii_do_not_shift_lines() -> None:
    code = '\ufeffs = "héllo ✓"\n\nf(x)\n'
    ms = run("python", "f($X)", code)
    assert ms[0].start_line == 3


def test_crlf_lines() -> None:
    ms = run("python", "f($X)", "a = 1\r\nb = 2\r\nf(x)\r\n")
    assert ms[0].start_line == 3
