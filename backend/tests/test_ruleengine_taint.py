import time

from app.ruleengine import grammar
from app.ruleengine.match import Budget, prepare
from app.ruleengine.rules import evaluate, load_rules

PY = """rules:
  - id: taint-demo
    message: tainted
    severity: high
    languages: [python]
    mode: taint
    pattern-sources:
      - pattern: request.args.get(...)
    pattern-sinks:
      - pattern: os.system($C)
    pattern-sanitizers:
      - pattern: shlex.quote(...)
    fixtures:
      positive: ["os.system(request.args.get('c'))"]
      negative: ["os.system('ls')"]
"""
JS = """rules:
  - id: taint-js
    message: tainted
    severity: high
    languages: [javascript]
    mode: taint
    pattern-sources:
      - pattern: location.hash
    pattern-sinks:
      - pattern: $X.innerHTML = $Y
    fixtures:
      positive: ["el.innerHTML = location.hash"]
      negative: ["el.innerHTML = 'x'"]
"""


def flows(yaml_text: str, code: str, lang: str = "python"):
    rule = load_rules(yaml_text)[0]
    src = prepare(code)
    return evaluate(rule, lang, grammar.parse(lang, src), src, Budget(max_seconds=5))


def lines(code: str) -> list[int]:
    return [m.start_line for m in flows(PY, code)]


def test_direct_source_in_sink() -> None:
    assert lines("os.system(request.args.get('c'))\n") == [1]


def test_through_a_variable_with_a_trace() -> None:
    ms = flows(PY, "def f():\n    c = request.args.get('c')\n    os.system(c)\n")
    assert [m.start_line for m in ms] == [3]
    kinds = [k for _, k, _ in ms[0].trace]
    assert kinds[0] == "source" and kinds[-1] == "sink" and "propagation" in kinds


def test_sanitizer_clears() -> None:
    assert lines("def f():\n    c = shlex.quote(request.args.get('c'))\n    os.system(c)\n") == []
    assert lines("def f():\n    c = request.args.get('c')\n    os.system(shlex.quote(c))\n") == []


def test_reassignment_clears() -> None:
    assert lines("def f():\n    c = request.args.get('c')\n    c = 'ls'\n    os.system(c)\n") == []


def test_concatenation_fstring_and_format_propagate() -> None:
    for expr in ("'ls ' + c", "f'ls {c}'", "'ls %s' % c", "'ls {}'.format(c)", "c.strip()", "c[0]"):
        code = f"def f():\n    c = request.args.get('c')\n    d = {expr}\n    os.system(d)\n"
        assert lines(code) == [4], expr


def test_taint_in_one_branch_survives_the_if() -> None:
    code = (
        "def f(a):\n    c = 'x'\n    if a:\n        c = request.args.get('c')\n    os.system(c)\n"
    )
    assert lines(code) == [5]


def test_both_branches_clear() -> None:
    code = (
        "def f(a):\n    c = request.args.get('c')\n    if a:\n        c = 'x'\n"
        "    else:\n        c = 'y'\n    os.system(c)\n"
    )
    assert lines(code) == []


def test_taint_does_not_cross_functions() -> None:
    code = "def a():\n    c = request.args.get('c')\n\ndef b():\n    os.system(c)\n"
    assert lines(code) == []


def test_loop_carries_taint_to_a_sink_before_the_assignment() -> None:
    code = "def f(items):\n    c = 'x'\n    for i in items:\n        os.system(c)\n        c = request.args.get('c')\n"
    assert lines(code) == [4]


def test_loop_variable_from_tainted_iterable() -> None:
    code = "def f():\n    for i in request.args.get('c'):\n        os.system(i)\n"
    assert lines(code) == [3]


def test_javascript_flow() -> None:
    assert [
        m.start_line for m in flows(JS, "el.innerHTML = location.hash.slice(1)\n", "javascript")
    ] == [1]
    code = "function f() {\n  const h = location.hash;\n  el.innerHTML = h;\n}\n"
    assert [m.start_line for m in flows(JS, code, "javascript")] == [3]
    assert flows(JS, "el.innerHTML = 'safe'\n", "javascript") == []


def test_a_big_function_finishes() -> None:
    body = "".join(f"    v{i} = v{i - 1} + 'x'\n" for i in range(1, 500))
    code = "def f():\n    v0 = request.args.get('c')\n" + body + "    os.system(v499)\n"
    t0 = time.monotonic()
    assert len(lines(code)) == 1
    assert time.monotonic() - t0 < 5


def test_very_deep_expression_does_not_overflow_the_stack() -> None:
    code = (
        "def f():\n    c = "
        + "(" * 3000
        + "request.args.get('c')"
        + ")" * 3000
        + "\n    os.system(c)\n"
    )
    assert lines(code) in ([3], [])  # must not raise RecursionError
