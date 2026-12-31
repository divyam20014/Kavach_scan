import time

from app.codeguard.model import SourceFile
from app.ruleengine import engine
from app.ruleengine.rules import load_rules
from tests.test_ruleengine_taint import PY


def sf(path: str, text: str) -> SourceFile:
    return SourceFile(path, "python", text, len(text))


RULES = load_rules(PY)
HELPERS = sf("helpers.py", "import os\n\ndef run(cmd):\n    os.system(cmd)\n")
VIEWS = sf(
    "views.py", "from helpers import run\n\ndef view(request):\n    run(request.args.get('c'))\n"
)


def test_taint_crosses_files_and_the_trace_names_the_callee_file() -> None:
    res = engine.analyze([HELPERS, VIEWS], RULES)
    assert [(f.path, f.line) for f in res.findings] == [("views.py", 4)]
    steps = res.findings[0].trace
    assert steps[0].path == "views.py" and steps[0].description.startswith("request.args")
    assert any(s.kind == "call" and s.path == "views.py" for s in steps)
    assert steps[-1].kind == "sink" and steps[-1].path == "helpers.py"
    assert res.summaries >= 1
    assert any("function summaries" in w for w in res.warnings)


def test_helper_in_another_file_returns_a_source() -> None:
    src = sf("src.py", "def get():\n    return request.args.get('a')\n")
    use = sf("use.py", "import os\nfrom src import get\n\ndef v():\n    os.system(get())\n")
    res = engine.analyze([src, use], RULES)
    assert [(f.path, f.line) for f in res.findings] == [("use.py", 5)]
    assert res.findings[0].trace[0].path == "src.py"


def test_three_file_chain_and_module_alias_calls() -> None:
    mid = sf("mid.py", "from helpers import run\n\ndef relay(c):\n    run(c)\n")
    top = sf("top.py", "import mid\n\ndef view(request):\n    mid.relay(request.args.get('c'))\n")
    res = engine.analyze([HELPERS, mid, top], RULES)
    assert [(f.path, f.line) for f in res.findings] == [("top.py", 4)]
    paths = {s.path for s in res.findings[0].trace}
    assert {"top.py", "mid.py", "helpers.py"} <= paths


def test_mutual_recursion_across_files_terminates() -> None:
    a = sf("a.py", "from b import pong\n\ndef ping(x):\n    return pong(x)\n")
    b = sf("b.py", "from a import ping\n\ndef pong(y):\n    return ping(y)\n")
    c = sf(
        "c.py",
        "import os\nfrom a import ping\n\ndef v(request):\n    os.system(ping(request.args.get('c')))\n",
    )
    res = engine.analyze([a, b, c], RULES)
    assert res.files_analyzed == 3 and not res.skipped


def test_without_cross_function_nothing_crosses_a_file() -> None:
    assert engine.analyze([HELPERS, VIEWS], RULES, cross_function=False).findings == []
    assert engine.analyze([HELPERS, VIEWS], RULES, cross_function=False).summaries == 0


def test_single_file_findings_are_identical_in_both_modes() -> None:
    direct = sf(
        "d.py", "import os\n\ndef f(request):\n    c = request.args.get('c')\n    os.system(c)\n"
    )
    on = engine.analyze([direct], RULES)
    off = engine.analyze([direct], RULES, cross_function=False)
    key = lambda r: [(f.rule_id, f.path, f.line, f.anchor, f.fingerprint) for f in r.findings]  # noqa: E731
    assert key(on) == key(off) and len(on.findings) == 1


def test_a_file_that_does_not_parse_does_not_break_the_others() -> None:
    bad = sf("bad.py", "def (:\n  ))\n")
    res = engine.analyze([bad, HELPERS, VIEWS], RULES)
    assert [(f.path, f.line) for f in res.findings] == [("views.py", 4)]


def test_credential_in_a_cross_file_trace_is_masked() -> None:
    token = "ghp_" + "a1B2" * 9
    helper = sf("h2.py", f"import os\n\ndef run(cmd):\n    os.system('{token}' + cmd)\n")
    caller = sf("c2.py", "from h2 import run\n\ndef v(request):\n    run(request.args.get('c'))\n")
    res = engine.analyze([helper, caller], RULES)
    assert len(res.findings) == 1
    f = res.findings[0]
    blob = repr([f.message, f.code, f.anchor, f.extra, [(s.description, s.code) for s in f.trace]])
    assert token not in blob and "a1B2a1B2" not in blob
    assert any(s.path == "h2.py" for s in f.trace)


def test_long_call_chain_in_a_big_project_finishes_and_reports_the_limit() -> None:
    n = 5000
    body = ["import os\n", "def f0(x):\n    os.system(x)\n"]
    body += [f"def f{i}(x):\n    return f{i - 1}(x)\n" for i in range(1, n)]
    body.append(f"def view(request):\n    f{n - 1}(request.args.get('c'))\n")
    t0 = time.monotonic()
    res = engine.analyze([sf("big.py", "".join(body))], RULES)
    assert time.monotonic() - t0 < 60
    assert res.summaries >= n
    assert res.findings == []  # deeper than the call-depth limit: not followed
    assert any("call chains deeper than" in w for w in res.warnings)
