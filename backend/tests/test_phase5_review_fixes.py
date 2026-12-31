"""Fixes for the Phase 5 whole-branch review (each test failed before its fix)."""

import json
import time

from app.codeguard import correlate
from app.codeguard.intel import depuse
from app.codeguard.model import SourceFile
from app.ruleengine import engine, project, summary
from app.ruleengine.rules import load_rules
from tests.test_correlate_merge import mk
from tests.test_ruleengine_taint import JS, PY

RULES = load_rules(PY)
JRULES = load_rules(JS)


def sf(path: str, text: str, lang: str = "python") -> SourceFile:
    return SourceFile(path, lang, text, len(text))


def lines(files, rules=RULES, **kw):  # type: ignore[no-untyped-def]
    res = engine.analyze(files, rules, **kw)
    return sorted((f.path, f.line) for f in res.findings), res


# C1 ---------------------------------------------------------------------------------------
def test_hostile_import_text_is_scanned_in_linear_time() -> None:
    cases = [
        ("import" + "\n" * 30000 + "x\n", "javascript"),
        ("from " + "." * 200000 + "\n", "python"),
        ("/* " * 200000, "javascript"),
    ]
    for text, lang in cases:
        t0 = time.monotonic()
        project.file_imports(lang, text)
        depuse.index_imports([sf("a.js" if lang == "javascript" else "a.py", text, lang)])
        assert time.monotonic() - t0 < 2.0, text[:20]


# C2 ---------------------------------------------------------------------------------------
def test_local_helper_flows_keep_their_phase4_fingerprints() -> None:
    code = (
        "import os\n\ndef wrap(x):\n    return x.strip()\n\n"
        "def v(request):\n    os.system(wrap(request.args.get('a')))\n"
    )
    on = engine.analyze([sf("a.py", code)], RULES)
    off = engine.analyze([sf("a.py", code)], RULES, cross_function=False)
    assert len(off.findings) == 1
    assert [f.fingerprint for f in on.findings] == [f.fingerprint for f in off.findings]


# C3 ---------------------------------------------------------------------------------------
def test_flows_the_summary_cannot_model_are_not_lost() -> None:
    cases = [
        (
            "import os\ndef join(*p):\n    return ' '.join(p)\ndef v(request):\n"
            "    os.system(join('ls', request.args.get('d')))\n",
            "python",
            RULES,
        ),
        (
            "function build({host}) { return 'ping ' + host }\n"
            "function h(req) { exec(build(req.query.c)); }\n",
            "javascript",
            JRULES,
        ),
        (
            "function build(c) { return new Promise(r => r('ls ' + c)) }\n"
            "async function h(req) { exec(await build(req.query.c)); }\n",
            "javascript",
            JRULES,
        ),
        (
            "import os\ndef gen(c):\n    yield c\ndef v(request):\n"
            "    for x in gen(request.args.get('c')):\n        os.system(x)\n",
            "python",
            RULES,
        ),
        (
            "import os\ndef f(a):\n    return a\ndef v(request):\n"
            "    os.system(f(*[request.args.get('c')]))\n",
            "python",
            RULES,
        ),
    ]
    for code, lang, rules in cases:
        path = "a.py" if lang == "python" else "a.js"
        off, _ = lines([sf(path, code, lang)], rules, cross_function=False)
        on, _ = lines([sf(path, code, lang)], rules)
        # Phase 4 itself may not flag the destructured case; it must still never lose one.
        assert (off or lang == 'javascript') and on == off, code


# C4 ---------------------------------------------------------------------------------------
def test_sanitizing_helper_called_inside_a_helper_gives_no_finding() -> None:
    code = (
        "import os, shlex\ndef safe(x):\n    return shlex.quote(x)\n"
        "def run(c):\n    os.system(safe(c))\n"
        "def v(request):\n    run(request.args.get('c'))\n"
    )
    assert lines([sf("a.py", code)])[0] == []


# C5 / C6 / I4 -----------------------------------------------------------------------------
def test_history_and_adjacent_credentials_are_never_merged() -> None:
    hist = mk("CG-GIT-1", "git_history", path=".env", line=0, cwe=(798,))
    head = mk("CG-SEC-1", "secrets", path=".env", line=1, cwe=(798,))
    assert len(correlate.merge_engines([hist, head])[0]) == 2
    a = mk("CG-SEC-1", "secrets", path="s.py", line=4, cwe=(798,))
    b = mk("CG-CFG-19", "configuration", path="s.py", line=5, cwe=(798,))
    assert len(correlate.merge_engines([a, b])[0]) == 2


def test_merge_pairs_equal_lines_first_and_records_absorbed_locations() -> None:
    b = mk("B", "rules", line=11)
    a10, a11 = mk("A1", "injection", line=10), mk("A2", "injection", line=11)
    out, n = correlate.merge_engines([b, a10, a11])
    assert n == 1 and sorted(f.line for f in out) == [10, 11]
    merged = next(f for f in out if f.extra.get("merged_engines"))
    assert merged.line == 11 and "a.py:11" in merged.extra["merged_locations"]


def test_merge_keeps_route_context_and_best_confidence() -> None:
    a = mk(
        "CG-PY-CMDI", "injection", sev="high", conf="confirmed", function="view", vuln_class="cmdi"
    )
    b = mk("KV-R-py-command-injection", "rules", sev="critical", conf="probable", line=11)
    win = correlate.merge_engines([a, b])[0][0]
    assert win.severity == "critical" and win.confidence == "confirmed"
    assert win.extra["function"] == "view" and win.extra["vuln_class"] == "cmdi"


# C7 / C8 / I3 -----------------------------------------------------------------------------
def test_imports_hidden_in_strings_or_comments_are_read_correctly() -> None:
    js = (
        "app.get('/api/*', h); const _ = require('lodash'); /* x */\nconst i = require('a'); // c\n"
    )
    idx = depuse.index_imports([sf("a.js", js, "javascript")])
    assert set(idx.by_module) == {"lodash", "a"}
    idx = depuse.index_imports(
        [sf("b.js", "/* require('gone') */ // require('gone2')\n", "javascript")]
    )
    assert not idx.by_module


def test_alias_table_has_no_partial_entries() -> None:
    assert "pywin32" not in depuse.PYTHON_ALIASES
    assert "python_multipart" in depuse.PYTHON_ALIASES["python-multipart"]
    g = depuse.import_names("pypi", "pywin32")
    assert g is not None and not g.certain


def test_unindexed_sources_make_not_imported_unknown() -> None:
    idx = depuse.index_imports([sf("a.js", "x", "javascript")])
    idx.incomplete = "some source files were not indexed"
    pk = {"package.json": json.dumps({"dependencies": {"left-pad": "1"}})}
    r = depuse.classify("left-pad", "npm", "package.json", idx, pk)
    assert r.state == "unknown" and "not indexed" in r.reason


def test_a_deeply_chained_expression_does_not_break_indexing() -> None:
    text = "import yaml\nx = " + " + ".join(["1"] * 3000) + "\n"
    assert "yaml" in depuse.index_imports([sf("big.py", text)]).by_module


def test_lockfile_only_package_that_is_imported_is_imported() -> None:
    idx = depuse.index_imports([sf("src/a.js", "require('qs')", "javascript")])
    r = depuse.classify("qs", "npm", "package-lock.json", idx, {"package-lock.json": "{}"})
    assert r.state == "imported"


# I1 / I2 ----------------------------------------------------------------------------------
def test_relay_file_is_kept_when_another_language_also_has_a_taint_rule() -> None:
    files = [
        sf("view.py", "from relay import go\n\ndef v(request):\n    go(request.args.get('c'))\n"),
        sf("relay.py", "from helper import run\n\ndef go(c):\n    run(c)\n"),
        sf("helper.py", "import os\n\ndef run(c):\n    os.system(c)\n"),
        sf("a.js", "function f(req) { exec(req.query.c); }\n", "javascript"),
    ]
    got, _ = lines(files, [*JRULES, *RULES])
    assert ("view.py", 4) in got


def test_a_parameter_or_nested_function_named_like_a_helper_is_not_the_helper() -> None:
    code = (
        "import os\n\ndef run(c):\n    os.system(c)\n\n"
        "def v(request, run):\n    run(request.args.get('c'))\n"
        "def w(request):\n    def run(x):\n        return 1\n    run(request.args.get('c'))\n"
    )
    assert lines([sf("a.py", code)])[0] == []
    js = [
        sf("db.js", "function run(c) { exec(c); }\nmodule.exports = { run };\n", "javascript"),
        sf(
            "h.js",
            "const { run } = require('./db');\nfunction f(req, run) { run(req.query.c); }\n",
            "javascript",
        ),
    ]
    assert lines(js, JRULES)[0] == []


def test_a_name_imported_twice_is_not_resolved() -> None:
    got = project.file_imports(
        "python", "try:\n    from a import run\nexcept ImportError:\n    from b import run\n"
    )
    t = project.SummaryTable()
    s = summary.Summary("run", "a.py", ("x",), {0: ((1, "param", "x"),)}, None, frozenset())
    t.add("a.py", [s], {})
    t.add("b.py", [s], {})
    t.add("m.py", [], got)
    assert t.resolve("m.py", "run", "") is None


# I5 / I6 / I7 -----------------------------------------------------------------------------
def test_deep_nesting_skips_are_reported() -> None:
    lvl = 250
    nest = "import os\ndef n(a):\n" + "".join(" " * (i + 1) + "if a:\n" for i in range(lvl))
    nest += " " * (lvl + 1) + "os.system(a)\n"
    _, res = lines(
        [sf("n.py", nest), sf("m.py", "def f(request):\n    return request.args.get('c')\n")]
    )
    assert any("could not be summarised" in w or "skipped" in w for w in res.warnings)


def test_a_helper_with_a_long_chain_before_its_sink_still_has_a_summary() -> None:
    steps = "".join(f"    v{i} = v{i - 1}\n" for i in range(1, 15))
    code = f"import os\ndef run(c):\n    v0 = c\n{steps}    os.system(v14)\ndef v(request):\n    run(request.args.get('c'))\n"
    assert lines([sf("a.py", code)])[0] == [("a.py", 20)]
