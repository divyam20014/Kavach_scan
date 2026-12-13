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

JS_THIS = """function Dao(db) {
  this.getBy = (userId, threshold, cb) => {
    col.find({ $where: `this.stocks > '${threshold}'` });
  };
}
function Routes() {
  this.show = (req, res) => {
    const threshold = req.query.threshold;
    dao.getBy(1, threshold, cb);
  };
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


def test_ambiguous_function_names_resolve_only_to_the_callers_own_file(tmp_path: Path) -> None:
    """A name defined in several files is the caller's own definition when its file has one (a file-local helper);
    a caller in a third file is left unresolved."""
    other = "function runQuery(db, term) {\n  return 1;\n}\n"
    assert _inter(_scan(tmp_path, {"a.js": JS, "b.js": other})) == [("sql_injection", "a.js", 2)]
    d = tmp_path / "third"
    d.mkdir()
    sink = JS.split("app.get")[0]
    caller = "app.get" + JS.split("app.get")[1]
    assert _inter(_scan(d, {"a.js": sink, "b.js": sink, "c.js": caller})) == []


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


def _chain(depth: int) -> str:
    """handler -> f1 -> f2 -> ... -> f<depth> (the last one holds the SQL sink)."""
    parts = []
    for i in range(1, depth + 1):
        if i == depth:
            parts.append(f"function f{i}(db, v) {{\n  return db.query(\"select \" + v);\n}}\n")
        else:
            parts.append(f"function f{i}(db, v) {{\n  return f{i + 1}(db, v);\n}}\n")
    parts.append("app.get('/c', (req, res) => {\n  const q = req.query.q;\n  f1(db, q);\n});\n")
    return "".join(parts)


def test_a_chain_of_calls_is_followed_and_the_trace_shows_every_hop(tmp_path: Path) -> None:
    findings = _scan(tmp_path, {"a.js": _chain(3)})
    inter = [f for f in findings if f.extra["interprocedural"] == "true"]
    assert [(f.extra["vuln_class"], f.line) for f in inter] == [("sql_injection", 8)]
    calls = [s.description for s in inter[0].trace if s.kind == "call"]
    assert all(any(f"f{i}()" in c for c in calls) for i in (1, 2, 3))  # the call at the handler and both inner hops
    assert inter[0].trace[0].kind == "source" and inter[0].trace[-1].kind == "sink"


def test_call_chains_beyond_the_depth_limit_are_not_followed_and_recursion_terminates(tmp_path: Path) -> None:
    assert _inter(_scan(tmp_path, {"a.js": _chain(4)})) == [("sql_injection", "a.js", 11)]  # handler -> f1 -> f2 -> f3 -> f4: 4 calls
    d = tmp_path / "deep"
    d.mkdir()
    assert _inter(_scan(d, {"a.js": _chain(5)})) == []  # 5 calls from the handler to the sink: beyond the limit
    r = tmp_path / "rec"
    r.mkdir()
    recursive = (
        "function a(db, v) {\n  return b(db, v);\n}\nfunction b(db, v) {\n  a(db, v);\n  return db.query('x' + v);\n}\n"
        "app.get('/r', (req, res) => {\n  const q = req.query.q;\n  a(db, q);\n});\n"
    )
    assert _inter(_scan(r, {"a.js": recursive})) == [("sql_injection", "a.js", 6)]


def test_command_line_and_environment_sources_are_low_severity_and_labelled(tmp_path: Path) -> None:
    """Found on real npm code: CLI/build scripts reading a file named by process.argv are operator input."""
    cli = "const fs = require('fs');\nconst data = fs.readFileSync(process.argv[2], 'utf8');\n"
    web = "app.get('/f', (req, res) => {\n  const d = fs.readFileSync(req.query.file);\n});\n"
    (tmp_path / "cli.js").write_text(cli, encoding="utf-8")
    (tmp_path / "web.js").write_text(web, encoding="utf-8")
    by_path = {f.path: f for f in analyze(build_inventory(tmp_path).files)}
    assert by_path["cli.js"].severity == "low" and by_path["cli.js"].extra["source_kind"] == "cli"
    assert "operator controls" in by_path["cli.js"].explanation
    assert by_path["web.js"].severity == "medium" and by_path["web.js"].extra["source_kind"] == "http"


def _java(*sources: str) -> list[tuple[str, str, int]]:
    import re

    from app.codeguard.model import SourceFile

    # Java requires a public class to live in a file of the same name, which the receiver-type lookup relies on
    files = [SourceFile(f"src/{re.search(r'class (\w+)', s).group(1)}.java", "java", s, len(s)) for s in sources]  # type: ignore[union-attr]
    return sorted((f.extra["vuln_class"], f.path, f.line) for f in analyze(files))


def test_java_wrapped_assignments_and_annotation_arguments_still_reach_the_sink() -> None:
    code = """class F0 {
  @PostMapping("/x")
  public R go(@RequestParam(value = "u") String user) {
    return run(user);
  }
  protected R run(String name) {
    String query =
        "SELECT * FROM t WHERE n = '" + name + "'";
    Statement s = c.createStatement();
    s.executeQuery(query);
    return null;
  }
}
"""
    assert [c for c, _, _ in _java(code)] == ["sql_injection"]


def test_java_calls_through_super_a_typed_field_and_overloads_resolve_to_the_right_class() -> None:
    base = """class Base {
  protected R execute(String file, String name) {
    File f = new File(dir, name);
    return null;
  }
}
"""
    sub = """class Sub extends Base {
  @PostMapping("/u")
  public R up(@RequestParam("n") String name) {
    return super.execute("f", name);
  }
}
"""
    found = _java(base, sub)
    assert [c for c, _, _ in found] == ["path_traversal"], found  # and not an SQL injection through `.execute(`

    service = """class Svc {
  R run(String cmd) {
    return run(cmd, 1);
  }
  R run(String cmd, int n) {
    Runtime.getRuntime().exec(cmd);
    return null;
  }
  R other(String a, String b, String c) {
    return null;
  }
}
"""
    caller = """class Ctl {
  private final Svc svc;
  @GetMapping("/c")
  public R go(@RequestParam String c) {
    return svc.run(c);
  }
}
"""
    assert "command_injection" in [c for c, _, _ in _java(service, caller)]


def test_java_xml_parsers_are_xxe_sinks_unless_hardened_unconditionally() -> None:
    open_parser = """class P {
  @PostMapping("/x")
  public R h(@RequestBody String xml)
      throws Exception {
    var xif = XMLInputFactory.newInstance();
    var r = xif.createXMLStreamReader(new StringReader(xml));
    return null;
  }
}
"""
    assert [c for c, _, _ in _java(open_parser)] == ["xxe"]
    hardened = open_parser.replace("var r =", 'xif.setProperty(XMLInputFactory.SUPPORT_DTD, false);\n    var r =')
    assert _java(hardened) == []
    conditional = open_parser.replace("var r =", 'if (secure) {\n      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");\n'
                                      '      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");\n    }\n    var r =')
    assert [c for c, _, _ in _java(conditional)] == ["xxe"]


def test_java_crypto_update_is_not_a_sql_sink() -> None:
    code = """class V {
  @PostMapping("/v")
  public R verify(@RequestParam String message) throws Exception {
    Signature instance = Signature.getInstance("SHA256withRSA");
    instance.update(message.getBytes("UTF-8"));
    return null;
  }
}
"""
    assert _java(code) == []


def _cs(*sources: str) -> list[tuple[str, str, int]]:
    import re

    from app.codeguard.model import SourceFile

    files = [SourceFile(f"src/{re.search(r'(?:class|interface) (\w+)', s).group(1)}.cs", "csharp", s, len(s)) for s in sources]  # type: ignore[union-attr]
    return sorted((f.extra["vuln_class"], f.path, f.line) for f in analyze(files))


CS_IFACE = """public interface IDb {
    bool Login(string email);
}
"""
CS_IMPL_A = """public class MyDb : IDb {
    public bool Login(string email) {
        string sql = "select * from users where email = '" + email + "'";
        var da = new MySqlDataAdapter(sql, conn);
        return true;
    }
}
"""
CS_IMPL_B = """public class LiteDb : IDb {
    public bool Login(string email) {
        var cmd = new SQLiteCommand("select * from users where email = '" + email + "'", conn);
        return true;
    }
}
"""
CS_PAGE = """public partial class LoginPage : Page {
    IDb du = Settings.Provider;
    protected void Go(object sender, EventArgs e) {
        string email = txtUserName.Text;
        du.Login(email);
    }
}
"""


def test_csharp_webforms_controls_are_sources_and_interface_calls_reach_every_implementation() -> None:
    found = _cs(CS_IFACE, CS_IMPL_A, CS_IMPL_B, CS_PAGE)
    assert [(c, p) for c, p, _ in found] == [("sql_injection", "src/LiteDb.cs"), ("sql_injection", "src/MyDb.cs")], found
    # a call through a type that nothing in the project implements is not resolved
    assert _cs(CS_IMPL_A, CS_IMPL_B, CS_PAGE.replace("IDb du", "ILogger du")) == []


def test_conditional_reassignment_to_a_constant_does_not_make_the_value_safe() -> None:
    page = """public partial class P : Page {
    protected void Go(object sender, EventArgs e) {
        string url = Request.QueryString["ReturnUrl"];
        if (url == null)
            url = "/home";
        Response.Redirect(url);
    }
}
"""
    assert [c for c, _, _ in _cs(page)] == ["open_redirect"]
    straight = page.replace("        if (url == null)\n            url = \"/home\";\n", "        url = \"/home\";\n")
    assert _cs(straight) == []


def test_java_zip_entry_names_are_a_path_source_only() -> None:
    code = """class Z0 {
  public void unzip(ZipInputStream in, Statement st) {
    ZipEntry e = in.getNextEntry();
    File f = new File(dir, e.getName());
    st.execute("DELETE FROM t WHERE n = '" + e.getName() + "'");
  }
}
"""
    assert [(c, ln) for c, _, ln in _java(code)] == [("path_traversal", 4)]


def test_java_jwt_header_values_reach_sql_and_url_sinks() -> None:
    code = """class J0 {
  public byte[] resolve(JwsHeader header, Statement st) throws Exception {
    final String kid = (String) header.get("kid");
    st.executeQuery("SELECT key FROM keys WHERE id = '" + kid + "'");
    var jku = decoded.getHeaderClaim("jku");
    new URL(jku.asString());
    return null;
  }
}
"""
    assert [(c, ln) for c, _, ln in _java(code)] == [("sql_injection", 4), ("ssrf", 6)]


def _js(code: str) -> list[tuple[str, int]]:
    from app.codeguard.model import SourceFile

    return sorted((f.extra["vuln_class"], f.line) for f in analyze([SourceFile("src/r.ts", "typescript", code, len(code))]))


def test_string_type_guard_clears_nosql_injection_but_not_other_classes() -> None:
    guarded = """app.post('/r', (req, res) => {
  if (typeof req.body.id !== 'string') {
    res.status(400).send()
    return
  }
  db.reviews.update({ _id: req.body.id }, { $set: { m: 1 } })
  db.query("SELECT * FROM t WHERE i = '" + req.body.id + "'")
})
"""
    assert _js(guarded) == [("sql_injection", 7)]
    unguarded = guarded.replace("typeof req.body.id !== 'string'", "!req.body.id")
    assert [c for c, _ in _js(unguarded)] == ["nosql_injection", "sql_injection"]


JAVA_WRITE = """class CommentApi {
  @PostMapping("/c")
  public void save(@RequestParam String note, Repo repo) {
    Comment c = new Comment();
    c.setNote(note);
    c.setLabel("fixed");
    repo.save(c);
  }
}
"""
JAVA_READ = """class Report {
  public void run(Statement st, Comment c) throws Exception {
    String n = c.getNote();
    st.executeQuery("SELECT * FROM t WHERE n = '" + n + "'");
    st.executeQuery("SELECT * FROM t WHERE l = '" + c.getLabel() + "'");
  }
}
"""


def test_java_stored_field_read_is_a_second_order_source() -> None:
    from app.codeguard.model import SourceFile

    files = [SourceFile("src/CommentApi.java", "java", JAVA_WRITE, len(JAVA_WRITE)),
             SourceFile("src/Report.java", "java", JAVA_READ, len(JAVA_READ))]
    found = analyze(files)
    got = [(f.extra["vuln_class"], f.path, f.line, f.extra["source_kind"]) for f in found]
    assert got == [("sql_injection", "src/Report.java", 4, "stored")], got
    assert "second-order" in found[0].explanation and "CommentApi.java:5" in found[0].message


def test_stored_taint_skips_generic_fields_receivers_and_xss() -> None:
    from app.codeguard.model import SourceFile

    write = JAVA_WRITE.replace("c.setNote(note);", "c.setName(note);\n    response.setNote(note);")
    read = JAVA_READ.replace("getNote", "getName")
    files = [SourceFile("src/CommentApi.java", "java", write, len(write)), SourceFile("src/Report.java", "java", read, len(read))]
    assert analyze(files) == []  # `name` is too generic and `response` is not an entity


CS_WRITE = """public class CommentsController : Controller {
    [HttpPost]
    public IActionResult Add(string note) {
        var c = new Comment { Note = note, Label = "x" };
        repo.Save(c);
        return Ok();
    }
}
"""
CS_READ = """public class Job {
    public void Run(Comment c) {
        var cmd = new SqlCommand("SELECT * FROM t WHERE n = '" + c.Note + "'");
        var ok = new SqlCommand("SELECT * FROM t WHERE n = '" + c.Label + "'");
    }
}
"""


def test_csharp_stored_property_read_is_a_second_order_source() -> None:
    from app.codeguard.model import SourceFile

    files = [SourceFile("src/CommentsController.cs", "csharp", CS_WRITE, len(CS_WRITE)),
             SourceFile("src/Job.cs", "csharp", CS_READ, len(CS_READ))]
    got = [(f.extra["vuln_class"], f.path, f.line, f.extra["source_kind"]) for f in analyze(files)]
    assert got == [("sql_injection", "src/Job.cs", 3, "stored")], got


def _go(*sources: tuple[str, str]) -> list[tuple[str, str, int]]:
    from app.codeguard.model import SourceFile

    files = [SourceFile(path, "go", code, len(code)) for path, code in sources]
    return sorted((f.extra["vuln_class"], f.path, f.line) for f in analyze(files))


GO_LDAP = """package main

func handleItem(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	var cn string
	if val, ok := r.Form["cn"]; ok {
		cn = val[0]
	}
	filter := fmt.Sprintf("(cn=%s)", cn)
	res, _ := conn.Search(ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, filter, nil, nil))
	fmt.Fprintf(w, "<p>%d</p>", len(res.Entries))
	safe := fmt.Sprintf("(cn=%s)", ldap.EscapeFilter(cn))
	conn.Search(ldap.NewSearchRequest("dc=x", 2, 0, 0, 0, false, safe, nil, nil))
}
"""


def test_go_if_init_assignment_ldap_sink_escape_and_len() -> None:
    assert _go(("main.go", GO_LDAP)) == [("ldap_injection", "main.go", 10)]


def test_helper_that_returns_request_data_is_a_source_in_other_files() -> None:
    helper = """package common

func GetUserInput(r *http.Request) string {
	return r.URL.Query().Get("input")
}

func Wrapper(r *http.Request) string {
	return GetUserInput(r)
}
"""
    use = """package main

func run(w http.ResponseWriter, r *http.Request) {
	in := common.Wrapper(r)
	exec.Command("sh", "-c", in).Run()
}
"""
    assert _go(("common/in.go", helper), ("main.go", use)) == [("command_injection", "main.go", 5)]
    # a helper that sanitises its result is not a source
    clean = helper.replace('return r.URL.Query().Get("input")', 'return uuid.MustParse(r.URL.Query().Get("input")).String()')
    assert _go(("common/in.go", clean), ("main.go", use)) == []


def _kt(code: str, lang: str = "kotlin") -> list[tuple[str, int]]:
    from app.codeguard.model import SourceFile

    ext = "kt" if lang == "kotlin" else "java"
    return sorted((f.extra["vuln_class"], f.line) for f in analyze([SourceFile(f"A.{ext}", lang, code, len(code))]))


ANDROID_KT = """import android.webkit.WebView
import android.content.Intent

class WebActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        val webview = findViewById<WebView>(R.id.webview)
        val url = intent.getStringExtra("url")
        webview.loadUrl(url)
        webview.loadUrl("https://shop.example.com")
        val extra = intent.getParcelableExtra<Intent>("extra_intent")
        startActivity(extra)
        val uri = intent.data
        contentResolver.query(uri, null, null, null, null)
        contentResolver.openInputStream(uri)
        db.rawQuery("SELECT * FROM t WHERE n = '" + url + "'", null)
    }
}
"""


def test_android_intent_extras_reach_webview_intent_launch_content_and_sql_sinks() -> None:
    got = _kt(ANDROID_KT)
    assert got == [("intent_redirection", 11), ("path_traversal", 14), ("sql_injection", 15), ("webview_injection", 8)], got


def test_android_java_getintent_extras() -> None:
    code = """import android.webkit.WebView;
public class W extends Activity {
  protected void onCreate(Bundle b) {
    String u = getIntent().getStringExtra("url");
    webView.loadUrl(u);
    db.execSQL("DELETE FROM t WHERE n = '" + u + "'");
  }
}
"""
    assert _kt(code, "java") == [("sql_injection", 6), ("webview_injection", 5)]
    # not an Android file: no WebView sink
    assert _kt(code.replace("WebView", "Page").replace("loadUrl", "load"), "java") == [("sql_injection", 6)]


def _rb(code: str) -> list[tuple[str, int]]:
    from app.codeguard.model import SourceFile

    return sorted((f.extra["vuln_class"], f.line) for f in analyze([SourceFile("a.rb", "ruby", code, len(code))]))


def test_ruby_constantize_on_request_data_and_bare_defs() -> None:
    code = """class MobileController < ApplicationController
  def show
    model = params[:class].classify.constantize
    model.find(params[:id])
  end

  def safe
    model = "User".constantize
    model.all
  end
end
"""
    assert _rb(code) == [("code_injection", 3)]
    from app.codeguard.taint_lexical import _parse_funcdef

    assert _parse_funcdef("  def index", "ruby") == ("index", [])
    assert _parse_funcdef("  def self.find name, opts = {}", "ruby") == ("find", ["name", "opts"])
    assert _parse_funcdef("  def valid?", "ruby") == ("valid?", [])


def _php(code: str) -> list[tuple[str, int]]:
    from app.codeguard.model import SourceFile

    return sorted((f.extra["vuln_class"], f.line) for f in analyze([SourceFile("p.php", "php", code, len(code))]))


def test_php_lowercase_location_header_and_html_built_into_a_variable() -> None:
    code = """<?php
if (array_key_exists("redirect", $_GET)) {
	header ("location: " . $_GET['redirect']);
}
$html .= '<pre>Hello ' . $_GET['name'] . '</pre>';
$result = mysqli_query($db, "SELECT 1") or die('<pre>' . mysqli_error($db) . '</pre>');
$safe .= '<pre>Hello ' . htmlspecialchars($_GET['name']) . '</pre>';
"""
    assert _php(code) == [("open_redirect", 3), ("xss", 5)]


def test_php_validation_guard_and_request_body_read() -> None:
    code = """<?php
$target = $_REQUEST['ip'];
$octet = explode('.', $target);
if (is_numeric($octet[0]) && is_numeric($octet[1])) {
	$target = $octet[0] . '.' . $octet[1];
	$cmd = shell_exec('ping ' . $target);
}
$body = file_get_contents('php://input');
$raw = $_GET['x'];
$cmd2 = shell_exec('ls ' . $raw);
"""
    assert _php(code) == [("command_injection", 10)]


def _mass(lang: str, ext: str, code: str) -> list[int]:
    from app.codeguard.model import SourceFile

    found = analyze([SourceFile(f"A.{ext}", lang, code, len(code))])
    return sorted(f.line for f in found if f.extra["vuln_class"] == "mass_assignment")


def test_mass_assignment_ruby_php_js() -> None:
    rb = """class UsersController < ApplicationController
  def update
    user = User.find(params[:id])
    user.update(params[:user])
    user.update(params.require(:user).permit(:name, :email))
    User.create(name: params[:user][:name])
    attrs = params[:user]
    user.update_attributes(attrs)
    Pay.new(bank: params[:bank], num: params[:num])
  end

  def user_params
    params.require(:user).permit!
  end
end
"""
    assert _mass("ruby", "rb", rb) == [4, 8, 13]
    php = """<?php
function store($request) {
    Message::create($request->all());
    Message::create($request->only(['title', 'body']));
    $title = $request->input('title');
    Message::create(['title' => $title]);
}
"""
    assert _mass("php", "php", php) == [3]
    js = """app.post('/u', async (req, res) => {
  await User.create(req.body);
  await User.create({ ...req.body });
  await User.create({ email: req.body.email });
  const { email, name } = req.body;
  await User.create({ email, name });
  const data = req.body;
  await User.create({ email: data.email });
  await User.create(_.pick(req.body, ['email']));
  const t = (data.items ?? []).join(',');
  await User.create({ email: 'x', tags: t });
});
"""
    assert _mass("javascript", "js", js) == [2, 3]


def test_mass_assignment_bound_entity_java_csharp() -> None:
    java = """class A {
  @PostMapping("/c")
  public void create(@RequestBody Comment c, @RequestBody CommentDto d, @RequestParam String s) {
    repo.save(c);
    repo.save(d);
    repo.save(s);
  }
}
"""
    assert _mass("java", "java", java) == [4]
    cs = """public class UsersController : Controller {
  [HttpPost]
  public IActionResult Create([FromBody] User user) {
    _context.Users.Add(user);
    return Ok();
  }
  [HttpPost]
  public IActionResult Safe([Bind("Name,Email")] User user) {
    _context.Users.Add(user);
    return Ok();
  }
}
"""
    assert _mass("csharp", "cs", cs) == [4]


def test_js_property_assigned_arrow_is_a_callee(tmp_path: Path) -> None:
    findings = _scan(tmp_path, {"a.js": JS_THIS})
    assert ("nosql_injection", "a.js", 3) in _inter(findings)


JS_CLOSURE = """function Dao() {
  this.getBy = (userId, threshold, cb) => {
    const criteria = () => {
      if (threshold) {
        return {
          $where: `this.stocks > '${threshold}'`
        };
      }
      return { userId };
    };
    col.find(criteria()).toArray(cb);
  };
}
function Routes() {
  this.show = (req, res) => {
    const {
      userId
    } = req.params;
    const {
      threshold
    } = req.query;
    dao.getBy(userId, threshold, cb);
  };
}
"""


def test_js_local_closure_sees_parameters_and_multiline_destructuring_is_a_source(tmp_path: Path) -> None:
    findings = _scan(tmp_path, {"a.js": JS_CLOSURE})
    assert ("nosql_injection", "a.js", 6) in _inter(findings)


def test_nest_injected_service_resolves_among_same_named_methods(tmp_path: Path) -> None:
    findings = _scan(tmp_path, {
        "products.controller.ts": "class PC {\n  constructor(private readonly productsService: ProductsService) {}\n  @Get('s')\n"
                                  "  async s(@Query('name') name: string) {\n    return this.productsService.searchByName(name)\n  }\n}\n",
        "products.service.ts": "class ProductsService {\n  async searchByName(name: string): Promise<P[]> {\n"
                               "    return this.em.getConnection().execute(`select * from p where n = '${name}'`)\n  }\n}\n",
        "users.service.ts": "class UsersService {\n  async searchByName(query: string): Promise<U[]> {\n    return this.repo.find({ name: query })\n  }\n}\n",
    })
    assert ("sql_injection", "products.service.ts", 3) in _inter(findings)


def test_callee_sinks_see_the_imports_of_their_file(tmp_path: Path) -> None:
    findings = _scan(tmp_path, {"a.ts": "import { spawn } from 'child_process'\nclass A {\n  @Get('x')\n"
                                        "  async h(@Query('c') c: string) {\n    return this.s.launch(c)\n  }\n}\n"
                                        "class S {\n  async launch(c: string): Promise<string> {\n    return spawn(c, [])\n  }\n}\n"})
    assert any(v == "command_injection" for v, _, _ in _inter(findings))


MEMO_ROUTE = """function Memos(db) {
  const dao = new MemosDAO(db);
  this.add = (req, res, next) => {
    dao.insert(req.body.memo, (err) => next(err));
  };
}
"""
MEMO_DAO = """function MemosDAO(db) {
  const col = db.collection("memos");
  this.insert = (memo, callback) => {
    const doc = {
      memo,
      at: new Date()
    };
    col.insert(doc, (err, r) => callback(err, r));
  };
}
"""


def _stored(findings):  # type: ignore[no-untyped-def]
    return [(f.path, f.line) for f in findings if f.extra.get("source_kind") == "stored"]


def test_js_stored_field_written_through_a_dao_reaches_an_unescaped_template(tmp_path: Path) -> None:
    (tmp_path / "views").mkdir()
    (tmp_path / "views" / "memos.html").write_text("{% for d in list %}{{ marked(d.memo) }}{% endfor %}\n", encoding="utf-8")
    findings = _scan(tmp_path, {"route.js": MEMO_ROUTE, "dao.js": MEMO_DAO})
    assert ("views/memos.html", 1) in _stored(findings)


def test_js_stored_field_is_escaped_in_the_default_template_output(tmp_path: Path) -> None:
    (tmp_path / "views").mkdir()
    (tmp_path / "views" / "memos.ejs").write_text("<% list.forEach(d => { %><%= d.memo %><% }) %>\n", encoding="utf-8")
    for name, text in {"route.js": MEMO_ROUTE, "dao.js": MEMO_DAO}.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    assert _stored(analyze(build_inventory(tmp_path).files)) == []


def test_js_stored_field_needs_a_caller_that_passes_request_data(tmp_path: Path) -> None:
    (tmp_path / "views").mkdir()
    (tmp_path / "views" / "memos.ejs").write_text("<%- d.memo %>\n", encoding="utf-8")
    for name, text in {"route.js": "function r(req, res) { dao.insert('fixed note', cb); }\n", "dao.js": MEMO_DAO}.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    assert _stored(analyze(build_inventory(tmp_path).files)) == []


def test_js_stored_field_read_back_into_a_response(tmp_path: Path) -> None:
    findings = _scan(tmp_path, {"a.js": "app.post('/c', (req, res) => {\n  const c = { comment: req.body.comment };\n  Comment.create(c);\n});\n"
                                        "app.get('/c/:id', async (req, res) => {\n  const row = await Comment.findOne({ owner: 1 });\n"
                                        "  res.send('<p>' + row.comment + '</p>');\n});\n"})
    assert _stored(findings) == [("a.js", 7)]


def test_js_stored_field_escaped_on_write_or_in_the_template_is_not_reported(tmp_path: Path) -> None:
    (tmp_path / "views").mkdir()
    (tmp_path / "views" / "a.html").write_text("{{ marked(sanitize(d.note)) }}\n{{ d.memo | safe }}\n", encoding="utf-8")
    dao = ("function Dao(db) {\n  this.add = (memo, note, cb) => {\n    col.insert({ memo: escapeHtml(memo), note });\n  };\n}\n"
           "function R() {\n  this.go = (req, res) => {\n    dao.add(req.body.memo, req.body.note, cb);\n  };\n}\n")
    (tmp_path / "dao.js").write_text(dao, encoding="utf-8")
    got = _stored(analyze(build_inventory(tmp_path).files))
    assert got == []  # memo is escaped when stored; note is sanitised where it is rendered
