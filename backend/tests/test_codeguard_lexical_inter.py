"""One-hop interprocedural taint for the lexical languages (calls resolved by unique name)."""

from __future__ import annotations

from pathlib import Path

from app.codeguard import engine
from app.codeguard.inventory import build_inventory
from app.codeguard.taint_lexical import analyze

JS = """function runQuery(db, term) {
  return db.query("SELECT * FROM t WHERE n = '" + term + "'");
}
app.get('/s', (req, res) => {
  const q = req.query.q;
  runQuery(db, q);
});
"""

JAVA = """class A {
  private void run(String cmd) {
    Runtime.getRuntime().exec(cmd);
  }
  public void handle(HttpServletRequest request) {
    String c = request.getParameter("c");
    run(c);
  }
}
"""

GO = """package main

func runCmd(arg string) {
	exec.Command("sh", "-c", arg).Run()
}

func handler(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query().Get("x")
	runCmd(v)
}
"""

PHP = """<?php
function runIt($cmd) {
    system($cmd);
}
function handle() {
    $x = $_GET['x'];
    runIt($x);
}
"""

KOTLIN = """fun runIt(cmd: String, other: String) {
    Runtime.getRuntime().exec(cmd)
}
fun handle(request: HttpServletRequest) {
    val c = request.getParameter("c")
    runIt(other = "x", cmd = c)
}
"""

RUST = """fn run(arg: &str) {
    Command::new("sh").arg(arg).output();
}
async fn handler(q: web::Query<P>) {
    let v = q.cmd.clone();
    run(&v);
}
"""


def _scan(root: Path, files: dict[str, str]):  # type: ignore[no-untyped-def]
    for name, text in files.items():
        (root / name).write_text(text, encoding="utf-8")
    return analyze(build_inventory(root).files)


def _inter(findings):  # type: ignore[no-untyped-def]
    return [(f.extra["vuln_class"], f.path, f.line) for f in findings if f.extra["interprocedural"] == "true"]


def test_javascript_argument_reaches_the_sink_inside_the_callee(tmp_path: Path) -> None:
    findings = _scan(tmp_path, {"a.js": JS})
    assert _inter(findings) == [("sql_injection", "a.js", 2)]
    f = next(x for x in findings if x.extra["interprocedural"] == "true")
    assert f.confidence == "potential" and f.extra["analysis"] == "lexical" and f.extra["function"] == "runQuery"
    kinds = [s.kind for s in f.trace]
    assert kinds[0] == "source" and "call" in kinds and kinds[-1] == "sink"
    assert (f.trace[-1].path, f.trace[-1].line) == ("a.js", 2)


def test_java_go_php_kotlin_and_rust_calls_are_followed(tmp_path: Path) -> None:
    assert _inter(_scan(tmp_path, {"A.java": JAVA})) == [("command_injection", "A.java", 3)]
    d = tmp_path / "go"
    d.mkdir()
    assert _inter(_scan(d, {"m.go": GO})) == [("command_injection", "m.go", 4)]
    d = tmp_path / "php"
    d.mkdir()
    assert _inter(_scan(d, {"a.php": PHP})) == [("command_injection", "a.php", 3)]
    d = tmp_path / "kt"
    d.mkdir()
    assert _inter(_scan(d, {"A.kt": KOTLIN})) == [("command_injection", "A.kt", 2)]  # named argument maps to `cmd`
    d = tmp_path / "rs"
    d.mkdir()
    assert _inter(_scan(d, {"a.rs": RUST})) == [("command_injection", "a.rs", 2)]


def test_a_sanitised_argument_and_an_untainted_argument_are_not_reported(tmp_path: Path) -> None:
    sanitised = JS.replace("runQuery(db, q);", "runQuery(db, parseInt(q));")
    assert _inter(_scan(tmp_path, {"a.js": sanitised})) == []
    d = tmp_path / "lit"
    d.mkdir()
    literal = JS.replace("runQuery(db, q);", 'runQuery(db, "fixed");')
    assert _inter(_scan(d, {"a.js": literal})) == []


def test_ambiguous_function_names_are_left_unresolved(tmp_path: Path) -> None:
    other = "function runQuery(db, term) {\n  return 1;\n}\n"
    assert _inter(_scan(tmp_path, {"a.js": JS, "b.js": other})) == []


def test_one_sink_reached_from_two_call_sites_is_reported_once_and_direct_findings_win(tmp_path: Path) -> None:
    twice = JS.replace("  runQuery(db, q);\n", "  runQuery(db, q);\n  runQuery(db, q);\n")
    assert _inter(_scan(tmp_path, {"a.js": twice})) == [("sql_injection", "a.js", 2)]
    d = tmp_path / "direct"
    d.mkdir()
    direct = (
        "function runQuery(db, term) {\n"
        "  const own = req.query.own;\n"
        "  return db.query(\"SELECT \" + term + own);\n"
        "}\n"
        "app.get('/s', (req, res) => {\n  const q = req.query.q;\n  runQuery(db, q);\n});\n"
    )
    findings = _scan(d, {"a.js": direct})
    assert _inter(findings) == []  # the sink is already reported from the source read inside runQuery
    assert [(f.extra["vuln_class"], f.line) for f in findings] == [("sql_injection", 3)]


def test_untainted_callers_and_functions_without_parameters_stay_quiet(tmp_path: Path) -> None:
    src = (
        "function run(db, term) {\n  return db.query(\"x\" + term);\n}\n"
        "function other() {\n  const a = 'literal';\n  run(db, a);\n}\n"
    )
    assert analyze(build_inventory(_write(tmp_path, {"a.js": src})).files) == []


def _write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        (root / name).write_text(text, encoding="utf-8")
    return root


def test_interprocedural_findings_flow_through_the_full_engine(tmp_path: Path) -> None:
    _write(tmp_path, {"a.js": JS})
    res = engine.run_scan(tmp_path, list(engine.ALL_ENGINES), checkpoint=lambda: None)
    assert res.failed_engines == []
    assert any(f.extra.get("interprocedural") == "true" and f.extra.get("function") == "runQuery"
               for f in res.findings)


CALLEE = "function runQuery(db, term) {\n  return db.query(\"SELECT * FROM t WHERE n = '\" + term + \"'\");\n}\n"
CALLER = "app.get('/s', (req, res) => {\n  const q = req.query.q;\n  runQuery(db, q);\n});\n"


def test_cross_file_calls_resolve_in_the_same_directory_or_through_an_import_only(tmp_path: Path) -> None:
    same = tmp_path / "same"
    (same).mkdir()
    assert _inter(_scan(same, {"db.js": CALLEE, "routes.js": CALLER})) == [("sql_injection", "db.js", 2)]

    imported = tmp_path / "imported"
    (imported / "lib").mkdir(parents=True)
    (imported / "web").mkdir()
    (imported / "lib" / "dbhelpers.js").write_text(CALLEE, encoding="utf-8")
    (imported / "web" / "routes.js").write_text("const { runQuery } = require('../lib/dbhelpers');\n" + CALLER, encoding="utf-8")
    assert _inter(analyze(build_inventory(imported).files)) == [("sql_injection", "lib/dbhelpers.js", 2)]

    unrelated = tmp_path / "unrelated"
    (unrelated / "vendor" / "pkg").mkdir(parents=True)
    (unrelated / "web").mkdir()
    (unrelated / "vendor" / "pkg" / "install.js").write_text(CALLEE, encoding="utf-8")
    (unrelated / "web" / "routes.js").write_text(CALLER, encoding="utf-8")
    assert _inter(analyze(build_inventory(unrelated).files)) == []  # same name, no import, different directory


def test_promise_all_is_not_a_sql_sink(tmp_path: Path) -> None:
    """Found by running the engine over real npm code: `Promise.all(...)` matched the `.all(` SQL sink."""
    src = ("app.get('/x', async (req, res) => {\n  const ids = req.query.ids;\n"
           "  await Promise.all(ids.map((i) => load(i)));\n  await db.all('select ' + ids);\n});\n")
    got = [(f.extra["vuln_class"], f.line) for f in _scan(tmp_path, {"a.js": src})]
    assert got == [("sql_injection", 4)]
