"""Regression tests for the whole-branch review of the rule engine."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from app.codeguard import engine as cg
from app.codeguard.model import SourceFile
from app.ruleengine import engine as re_engine
from app.ruleengine import grammar
from app.ruleengine.engine import analyze, default_rules
from app.ruleengine.rules import RuleFileError, load_rules

TOKEN = "ghp_" + "Zk29xQpL7vR3mN8tB5wC1yD6fH0jA4sE2gUi"

TAINT = """rules:
  - id: t-cmd
    message: Tainted command.
    severity: high
    languages: [python]
    mode: taint
    pattern-sources:
      - pattern: request.args.get(...)
    pattern-sinks:
      - pattern: os.system($C)
    fixtures:
      positive: ["os.system(request.args.get('c'))"]
      negative: ["os.system('ls')"]
  - id: t-eval
    message: Eval.
    severity: high
    languages: [python]
    pattern: eval($X)
    fixtures:
      positive: ["eval(a)"]
      negative: ["evil(a)"]
"""


def py(path: str, text: str) -> SourceFile:
    return SourceFile(path, "python", text, len(text))


def js(path: str, text: str) -> SourceFile:
    return SourceFile(path, "javascript", text, len(text))


def run(files: list[SourceFile], rules=None):
    return analyze(files, rules if rules is not None else default_rules())


def ids(res) -> list[str]:
    return sorted({f.rule_id.removeprefix("KV-R-") for f in res.findings})


# ---- C1: mask before truncating -------------------------------------------------------------


def test_trace_does_not_show_a_token_cut_by_the_snippet_limit() -> None:
    code = f"def f():\n    c = request.args.get('c', 'abcd' + '{TOKEN}')\n    os.system(c)\n"
    res = run([py("a.py", code)], load_rules(TAINT))
    assert res.findings
    blob = " ".join(s.description + s.code for f in res.findings for s in f.trace)
    assert TOKEN[:14] not in blob and "Zk29xQpL" not in blob


def test_code_does_not_show_a_token_cut_by_the_line_limit() -> None:
    line = "eval(q); y = '" + "x" * 150 + f"'; k = '{TOKEN}'"
    res = run([py("a.py", line + "\n")], load_rules(TAINT))
    blob = " ".join(f.code + f.anchor for f in res.findings)
    assert res.findings and "Zk29xQpL" not in blob and "ghp_Zk" not in blob


def test_anchor_does_not_show_a_token_cut_by_the_anchor_limit() -> None:
    call = "eval(" + "(" * 280 + f"'{TOKEN}'" + ")" * 280 + ")"
    res = run([py("a.py", call + "\n")], load_rules(TAINT))
    blob = " ".join(f.code + f.anchor for f in res.findings)
    assert res.findings and "Zk29xQpL" not in blob


# ---- C2: a big ordinary file still gets every rule ------------------------------------------


def test_large_file_with_a_flow_at_the_end_is_not_skipped() -> None:
    filler = "".join(
        f"def view{i}(request):\n    x = {i}\n    return render(request, 'a.html', {{'x': x}})\n\n"
        for i in range(800)
    )
    tail = "def bad(request):\n    q = request.GET.get('q')\n    cursor.execute('select ' + q)\n"
    res = run([py("big.py", filler + tail)])
    assert "py-sql-injection" in ids(res)
    assert res.skipped == []


# ---- C3: nesting cannot fail the whole engine -----------------------------------------------


def test_deeply_nested_file_is_skipped_and_others_still_scan() -> None:
    nested = "{" * 1200 + "exec(req.query.c);" + "}" * 1200 + "\n"
    elif_chain = "if (a) { x(); }" + " else if (b) { y(); }" * 700 + "\n"
    res = run(
        [js("deep.js", nested), js("chain.js", elif_chain), py("ok.py", "eval(x)\n")],
    )
    assert any(f.path == "ok.py" for f in res.findings)
    assert any("deep.js" in s for s in res.skipped)


def test_run_scan_engine_does_not_fail_on_a_nested_file(tmp_path: Path) -> None:
    (tmp_path / "deep.js").write_text(
        "{" * 1500 + "exec(req.query.c);" + "}" * 1500, encoding="utf-8"
    )
    (tmp_path / "ok.py").write_text("eval(x)\n", encoding="utf-8")
    res = cg.run_scan(tmp_path, ["rules"], intelligence=False, sbom=False)
    assert res.statuses[0].status == "completed"
    assert any(f.path.endswith("ok.py") for f in res.findings)


def test_an_unexpected_error_in_one_rule_does_not_lose_other_findings(monkeypatch) -> None:
    from app.ruleengine import rules as rules_mod

    real = rules_mod.evaluate

    def flaky(rule, language, tree, source, budget):
        if rule.id == "t-cmd":
            raise RuntimeError("boom")
        return real(rule, language, tree, source, budget)

    monkeypatch.setattr(re_engine, "evaluate", flaky)
    res = run([py("a.py", "eval(x)\n")], load_rules(TAINT))
    assert [f.rule_id for f in res.findings] == ["KV-R-t-eval"] and res.warnings


# ---- I4: distinct vulnerabilities stay distinct ---------------------------------------------


def test_same_text_in_two_functions_gives_two_fingerprints() -> None:
    code = (
        "def a(request):\n    c = request.args.get('x')\n    os.system(c)\n\n"
        "def b(request):\n    c = request.args.get('y')\n    os.system(c)\n"
    )
    res = run([py("a.py", code)], load_rules(TAINT))
    fps = {f.fingerprint for f in res.findings if f.rule_id == "KV-R-t-cmd"}
    assert len(fps) == 2


def test_repeated_identical_statement_in_one_function_gives_distinct_fingerprints() -> None:
    res = run([py("a.py", "def f():\n    eval(x)\n    eval(x)\n")], load_rules(TAINT))
    assert len({f.fingerprint for f in res.findings}) == 2


def test_fingerprint_survives_a_line_shift() -> None:
    a = run([py("a.py", "def f():\n    eval(x)\n")], load_rules(TAINT)).findings[0]
    b = run([py("a.py", "\n\n# c\ndef f():\n    eval(x)\n")], load_rules(TAINT)).findings[0]
    assert a.fingerprint == b.fingerprint


# ---- I5: no critical findings on safe code --------------------------------------------------


@pytest.mark.parametrize(
    ("rule", "lang", "code"),
    [
        (
            "js-command-injection",
            "js",
            "function v() {\n  return /^\\d+$/.exec(req.params.id);\n}\n",
        ),
        (
            "js-nosql-injection",
            "js",
            "function v() {\n  return req.body.items.find(i => i.id === 1);\n}\n",
        ),
        (
            "py-command-injection",
            "py",
            "def v(self):\n    name = request.args.get('name')\n    os.system(self.name)\n",
        ),
        (
            "py-path-traversal",
            "py",
            "def v():\n    path = request.args.get('p')\n    open(settings.path)\n",
        ),
        (
            "py-sql-injection",
            "py",
            "def v(cursor):\n    q = request.args.get('q')\n    cursor.execute(build(q=1))\n",
        ),
        ("js-ssrf", "js", "function v() {\n  return fetch('/api/items' + location.search);\n}\n"),
    ],
)
def test_safe_code_is_not_flagged(rule: str, lang: str, code: str) -> None:
    f = py("a.py", code) if lang == "py" else js("a.js", code)
    assert rule not in ids(run([f]))


def test_real_regexp_exec_lookalike_still_flags_child_process() -> None:
    code = "function v() {\n  child_process.exec('ls ' + req.query.c);\n}\n"
    assert "js-command-injection" in ids(run([js("a.js", code)]))


# ---- I6: common forms are matched -----------------------------------------------------------


@pytest.mark.parametrize(
    ("rule", "lang", "code"),
    [
        (
            "py-jwt-signature-not-verified",
            "py",
            'jwt.decode(t, options={"verify_signature": False})\n',
        ),
        (
            "py-jwt-signature-not-verified",
            "py",
            "jwt.decode(t, key, options={'verify_signature': False}, algorithms=['HS256'])\n",
        ),
        ("js-cors-wildcard", "js", 'res.header("Access-Control-Allow-Origin", "*");\n'),
        (
            "py-command-injection",
            "py",
            "def v():\n    c = request.args.get('c')\n    subprocess.run(c, shell=True, check=True)\n",
        ),
        ("py-command-injection", "py", "def v(self):\n    os.system(self.request.GET.get('c'))\n"),
        ("py-command-injection", "py", "def v():\n    os.system(flask.request.args.get('c'))\n"),
        ("py-command-injection", "py", "def v():\n    os.system(request.args.getlist('c')[0])\n"),
        ("py-command-injection", "py", "def v():\n    os.system(request.form.to_dict()['c'])\n"),
        ("ts-insecure-random-secret", "js", "const token: string = Math.random().toString(36);\n"),
    ],
)
def test_common_forms_are_found(rule: str, lang: str, code: str) -> None:
    if lang == "py":
        res = run([py("a.py", code)])
    else:
        ext = "ts" if ": string" in code else "js"
        res = run(
            [SourceFile(f"a.{ext}", "typescript" if ext == "ts" else "javascript", code, len(code))]
        )
    assert rule in ids(res)


# ---- I7: taint semantics --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("lang", "code"),
    [
        (
            "py",
            "def v():\n    data = request.get_json()\n    data['x'] = 1\n    os.system(data['cmd'])\n",
        ),
        (
            "py",
            "def v():\n    c = request.args.get('c')\n    try:\n        c = int(c)\n    except ValueError:\n        pass\n    os.system(c)\n",
        ),
        (
            "js",
            "function v(req) {\n  switch (req.query.k) {\n    case 'a':\n      const c = req.query.c;\n      exec(c);\n  }\n}\n",
        ),
        (
            "js",
            "function v(req) {\n  const id = req.query.id;\n  pool.getConnection((e, conn) => conn.query('select ' + id));\n}\n",
        ),
    ],
)
def test_flows_that_were_lost_are_found(lang: str, code: str) -> None:
    res = run([py("a.py", code)] if lang == "py" else [js("a.js", code)])
    assert ids(res), code


# ---- I8: loader strictness ------------------------------------------------------------------

HEAD = (
    "rules:\n  - id: demo-rule\n    message: Demo.\n    severity: high\n    languages: [python]\n"
)
FIX = '    fixtures:\n      positive: ["f(a)"]\n      negative: ["g(a)"]\n'


def test_unbound_metavariable_in_a_taint_sink_is_refused() -> None:
    body = (
        "    mode: taint\n    pattern-sources:\n      - pattern: src()\n    pattern-sinks:\n"
        "      - patterns:\n          - pattern: sink($X)\n"
        "          - metavariable-regex:\n              metavariable: $NOPE\n              regex: a\n"
    )
    with pytest.raises(RuleFileError, match="NOPE"):
        load_rules(HEAD + body + FIX)


@pytest.mark.parametrize(
    "extra",
    [
        "    paths:\n      exclude: '**/vendor/**'\n",
        "    metadata:\n      owasp: A02\n",
        "    metadata:\n      cwe: 79\n",
        "    metadata:\n      remediation: [a]\n",
    ],
)
def test_wrong_value_types_are_refused(extra: str) -> None:
    with pytest.raises(RuleFileError):
        load_rules(HEAD + "    pattern: f($X)\n" + extra + FIX)


def test_duplicate_yaml_key_is_refused() -> None:
    with pytest.raises(RuleFileError, match="duplicate"):
        load_rules(HEAD + "    pattern: f($X)\n    pattern: g($X)\n" + FIX)


def test_recursive_alias_is_a_rule_error() -> None:
    with pytest.raises(RuleFileError):
        load_rules("rules: &a [*a]\n")


# ---- I9: parsing has a time limit -----------------------------------------------------------


def test_slow_parse_is_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(re_engine, "PARSE_SECONDS", 0.05)
    text = "a<" * 400_000
    t0 = time.monotonic()
    res = run([SourceFile("slow.ts", "typescript", text, len(text)), py("ok.py", "eval(x)\n")])
    assert time.monotonic() - t0 < 10
    assert any("slow.ts" in s for s in res.skipped)
    assert any(f.path == "ok.py" for f in res.findings)


def test_parse_timeout_api() -> None:
    with pytest.raises(grammar.ParseTimeout):
        grammar.parse("typescript", ("a<" * 400_000).encode(), timeout=0.01)


# ---- I10: the shown snippet is the right line -----------------------------------------------


def test_form_feed_does_not_shift_the_snippet() -> None:
    res = run([py("a.py", "x = 1\n\x0c\ny = 2\neval(x)\n")], load_rules(TAINT))
    (f,) = res.findings
    assert f.line == 4 and f.code == "eval(x)"
