from app.ruleengine import grammar, summary, taint
from app.ruleengine.match import Budget, prepare
from app.ruleengine.rules import load_rules
from tests.test_ruleengine_taint import JS, PY


def flows(code: str, lang: str = "python", rule: str = PY, with_summaries: bool = True):  # type: ignore[no-untyped-def]
    spec = load_rules(rule)[0].taint
    src = prepare(code)
    tree = grammar.parse(lang, src)
    table = None
    if with_summaries:
        table = summary.local_table(
            summary.summarize_file(spec, lang, tree, src, Budget(max_seconds=5), "m.py")
        )
    return taint.run(spec, lang, tree, src, Budget(max_seconds=5), summaries=table)


RUN = "def run(c):\n    os.system(c)\n"


def test_taint_through_a_helper_is_reported_at_the_call_with_a_trace() -> None:
    code = RUN + "def view(request):\n    run(request.args.get('c'))\n"
    ms = flows(code)
    assert [m.start_line for m in ms] == [4]
    kinds = [k for _, k, _ in ms[0].trace]
    assert kinds[0] == "source" and "call" in kinds and kinds[-1] == "sink"


def test_without_summaries_nothing_changes() -> None:
    code = RUN + "def view(request):\n    run(request.args.get('c'))\n"
    assert flows(code, with_summaries=False) == []


def test_helper_definition_alone_is_not_a_finding() -> None:
    assert flows(RUN + "def other():\n    run('ls')\n") == []


def test_wrapper_chains_up_to_the_depth_limit() -> None:
    def chain(n: int) -> str:
        code = "def h0(c):\n    os.system(c)\n"
        for i in range(1, n):
            code += f"def h{i}(c):\n    h{i - 1}(c)\n"
        return code + f"def view(request):\n    h{n - 1}(request.args.get('c'))\n"

    assert len(flows(chain(3))) == 1
    assert len(flows(chain(4))) == 1
    assert flows(chain(6)) == []


def test_function_returning_a_source() -> None:
    ms = flows("def get():\n    return request.args.get('a')\ndef v():\n    os.system(get())\n")
    assert [m.start_line for m in ms] == [4]


def test_returned_parameter_carries_taint() -> None:
    code = "def wrap(x):\n    return x.strip()\ndef v(request):\n    os.system(wrap(request.args.get('a')))\n"
    assert [m.start_line for m in flows(code)] == [4]


def test_sanitizing_helper_gives_no_finding() -> None:
    code = (
        "def safe(x):\n    return shlex.quote(x)\n"
        "def v(request):\n    os.system(safe(request.args.get('a')))\n"
    )
    assert flows(code) == []


def test_duplicate_function_names_are_not_resolved() -> None:
    code = RUN + "def run(c):\n    pass\ndef v(request):\n    run(request.args.get('c'))\n"
    assert flows(code) == []


def test_keyword_arguments_match_by_parameter_name() -> None:
    code = (
        "def run(a, c):\n    os.system(c)\ndef v(request):\n    run(c=request.args.get('c'), a=1)\n"
    )
    assert [m.start_line for m in flows(code)] == [4]
    safe = (
        "def run(a, c):\n    os.system(c)\ndef v(request):\n    run(a=request.args.get('c'), c=1)\n"
    )
    assert flows(safe) == []


def test_method_calls_on_self() -> None:
    code = (
        "class C:\n    def run(self, c):\n        os.system(c)\n"
        "    def view(self, request):\n        self.run(request.args.get('c'))\n"
    )
    assert [m.start_line for m in flows(code)] == [5]


def test_recursion_does_not_hang_or_crash() -> None:
    code = "def r(x):\n    return r(x)\ndef v(request):\n    os.system(r(request.args.get('c')))\n"
    assert [m.start_line for m in flows(code)] == [4]


def test_javascript_helper_and_handler() -> None:
    code = "function run(h) { el.innerHTML = h; }\nfunction handler() { run(location.hash); }\n"
    ms = flows(code, "javascript", JS)
    assert [m.start_line for m in ms] == [2]


def test_module_alias_call_uses_the_dotted_summary_name() -> None:
    spec = load_rules(PY)[0].taint
    helper = prepare(RUN)
    s = summary.summarize(
        spec, "python", grammar.parse("python", helper), helper, Budget(max_seconds=5), "helpers.py"
    )[0]
    code = prepare("def v(request):\n    h.run(request.args.get('c'))\n")
    tree = grammar.parse("python", code)
    ms = taint.run(spec, "python", tree, code, Budget(max_seconds=5), summaries={"h.run": s})
    assert [m.start_line for m in ms] == [2]
