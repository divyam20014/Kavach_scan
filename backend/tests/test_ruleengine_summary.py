from app.ruleengine import grammar, summary
from app.ruleengine.match import Budget, prepare
from app.ruleengine.rules import load_rules
from tests.test_ruleengine_taint import JS, PY


def summaries(yaml_text: str, code: str, lang: str = "python") -> dict[str, summary.Summary]:
    rule = load_rules(yaml_text)[0]
    src = prepare(code)
    tree = grammar.parse(lang, src)
    out = summary.summarize(rule.taint, lang, tree, src, Budget(max_seconds=5), "m.py")
    return {s.qual: s for s in out}


def test_parameter_reaching_a_sink() -> None:
    s = summaries(PY, "def run(cmd):\n    os.system(cmd)\n")["run"]
    assert s.params == ("cmd",) and s.path == "m.py"
    assert list(s.param_sinks) == [0]
    kinds = [k for _, k, _ in s.param_sinks[0]]
    assert kinds[0] == "param" and kinds[-1] == "sink"
    assert s.returns_source is None and s.returns_params == frozenset()


def test_only_the_parameter_that_reaches_the_sink() -> None:
    s = summaries(PY, "def f(a, b):\n    os.system(b)\n")["f"]
    assert list(s.param_sinks) == [1]


def test_return_value_carries_parameter_taint() -> None:
    s = summaries(PY, "def wrap(x):\n    return x.strip()\n")["wrap"]
    assert s.returns_params == frozenset({0}) and s.param_sinks == {}


def test_return_value_from_a_source() -> None:
    s = summaries(PY, "def src():\n    return request.args.get('a')\n")["src"]
    assert s.returns_source is not None and s.returns_source[0][1] == "source"
    assert s.returns_params == frozenset()


def test_sanitizing_helper_returns_nothing_tainted() -> None:
    s = summaries(PY, "def safe(x):\n    return shlex.quote(x)\n")["safe"]
    assert s.returns_params == frozenset() and s.returns_source is None


def test_methods_drop_self_and_defaults_and_kwonly_are_listed() -> None:
    code = (
        "class C:\n    def m(self, a, b=1, *args, k, **kw):\n        os.system(k)\n"
        "    @classmethod\n    def n(cls, x: str = 'a'):\n        os.system(x)\n"
    )
    out = summaries(PY, code)
    assert out["C.m"].params == ("a", "b", "*args", "k", "**kw")
    assert list(out["C.m"].param_sinks) == [3]
    assert out["C.n"].params == ("x",) and list(out["C.n"].param_sinks) == [0]


def test_keyword_only_marker_keeps_positions() -> None:
    s = summaries(PY, "def f(a, *, k):\n    os.system(k)\n")["f"]
    assert s.params == ("a", "*", "k") and list(s.param_sinks) == [2]


def test_recursion_terminates() -> None:
    s = summaries(PY, "def r(x):\n    return r(x)\n")["r"]
    assert s.returns_params == frozenset({0})
    m = summaries(PY, "def a(x):\n    return b(x)\ndef b(y):\n    return a(y)\n")
    assert m["a"].returns_params == frozenset({0}) and m["b"].returns_params == frozenset({0})


def test_javascript_function_arrow_and_method_forms() -> None:
    code = (
        "function run(h) { el.innerHTML = h; }\n"
        "const put = (a, b) => { el.innerHTML = b; };\n"
        "const id = (v) => v;\n"
        "class K { m(z) { el.innerHTML = z; } }\n"
    )
    out = summaries(JS, code, "javascript")
    assert list(out["run"].param_sinks) == [0]
    assert list(out["put"].param_sinks) == [1]
    assert out["id"].returns_params == frozenset({0})
    assert list(out["K.m"].param_sinks) == [0]


def test_deeply_nested_function_is_skipped_without_error() -> None:
    body = "".join("    " * i + "if x:\n" for i in range(1, 60))
    deep = "def deep(a):\n" + body + "    " * 60 + "os.system(a)\n"
    nested = "def ok(a):\n    os.system(a)\n"
    lvl = 250
    nest = "def n(a):\n" + "".join(" " * (i + 1) + "if a:\n" for i in range(lvl))
    nest += " " * (lvl + 1) + "os.system(a)\n"
    out = summaries(PY, deep + nested)
    assert "ok" in out
    assert "n" not in summaries(PY, nest + nested)
