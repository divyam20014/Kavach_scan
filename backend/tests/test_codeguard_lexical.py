"""Lexical taint analysis for JS/TS, Java, C#, PHP: positive and negative fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.codeguard.inventory import EXT_LANG
from app.codeguard.model import SourceFile
from app.codeguard.taint_lexical import analyze


def run(name: str, code: str):
    ext = "." + name.rsplit(".", 1)[1]
    sf = SourceFile(name, EXT_LANG[ext], code, len(code))
    return analyze([sf])


POS = [
    ("a.js", "sql_injection", "app.get('/u', (req, res) => {\n  const id = req.query.id;\n  db.query(`SELECT * FROM u WHERE id = ${id}`);\n});\n"),
    ("a.js", "command_injection", "const { exec } = require('child_process');\napp.get('/p', (req, res) => {\n  exec('ping ' + req.query.host);\n});\n"),
    ("a.js", "path_traversal", "app.get('/f', (req, res) => {\n  const n = req.params.name;\n  fs.readFile('/data/' + n, cb);\n});\n"),
    ("a.js", "ssrf", "app.get('/x', async (req, res) => {\n  const r = await axios.get(req.query.url);\n});\n"),
    ("a.js", "open_redirect", "app.get('/r', (req, res) => {\n  res.redirect(req.query.next);\n});\n"),
    ("a.js", "code_injection", "app.post('/e', (req, res) => {\n  eval(req.body.code);\n});\n"),
    ("a.js", "nosql_injection", "app.post('/l', async (req, res) => {\n  const u = await User.findOne(req.body);\n});\n"),
    ("a.js", "xss", "app.get('/h', (req, res) => {\n  res.send('<h1>Hello ' + req.query.name + '</h1>');\n});\n"),
    ("A.java", "sql_injection", "class C {\n  void h(HttpServletRequest request) {\n    String id = request.getParameter(\"id\");\n    stmt.executeQuery(\"SELECT * FROM u WHERE id = \" + id);\n  }\n}\n"),
    ("A.java", "command_injection", "class C {\n  void h(HttpServletRequest request) {\n    String h = request.getParameter(\"h\");\n    Runtime.getRuntime().exec(\"ping \" + h);\n  }\n}\n"),
    ("A.java", "path_traversal", "class C {\n  void h(HttpServletRequest request) {\n    File f = new File(\"/data/\" + request.getParameter(\"n\"));\n  }\n}\n"),
    ("A.java", "sql_injection", "class C {\n  @GetMapping(\"/u\")\n  public String h(@RequestParam String name) {\n    return jdbc.queryForObject(\"select * from u where n='\" + name + \"'\", String.class);\n  }\n}\n"),
    ("A.cs", "sql_injection", "class C {\n  public IActionResult H() {\n    var id = Request.Query[\"id\"];\n    var cmd = new SqlCommand(\"SELECT * FROM u WHERE id = \" + id, conn);\n    return Ok();\n  }\n}\n"),
    ("A.cs", "command_injection", "class C {\n  public IActionResult H([FromQuery] string host) {\n    Process.Start(\"ping\", host);\n    return Ok();\n  }\n}\n"),
    ("a.php", "sql_injection", "<?php\n$id = $_GET['id'];\n$r = mysqli_query($conn, \"SELECT * FROM u WHERE id = $id\");\n"),
    ("a.php", "command_injection", "<?php\nsystem('ping ' . $_GET['h']);\n"),
    ("a.php", "xss", "<?php\necho \"<p>Hello \" . $_GET['name'] . \"</p>\";\n"),
    ("a.php", "path_traversal", "<?php\ninclude($_GET['page'] . '.php');\n"),
    ("a.php", "deserialization", "<?php\n$o = unserialize($_COOKIE['d']);\n"),
    ("a.php", "sql_injection", "<?php\nDB::select(\"select * from u where id = \" . $request->input('id'));\n"),
]

NEG = [
    ("a.js", "app.get('/u', (req, res) => {\n  db.query('SELECT * FROM u WHERE id = ?', [req.query.id]);\n});\n"),
    ("a.js", "app.get('/u', (req, res) => {\n  const id = parseInt(req.query.id, 10);\n  db.query(`SELECT * FROM u WHERE id = ${id}`);\n});\n"),
    ("a.js", "app.get('/x', (req, res) => {\n  res.json({ q: req.query.q });\n});\n"),
    ("a.js", "app.get('/f', (req, res) => {\n  const n = path.basename(req.params.name);\n  fs.readFile('/data/' + n, cb);\n});\n"),
    ("a.js", "app.get('/p', (req, res) => {\n  execFile('ping', ['-c', '1', req.query.host]);\n});\n"),
    ("A.java", "class C {\n  void h(HttpServletRequest request) {\n    String id = request.getParameter(\"id\");\n    PreparedStatement ps = c.prepareStatement(\"SELECT * FROM u WHERE id = ?\");\n    ps.setString(1, id);\n  }\n}\n"),
    ("A.java", "class C {\n  void h(HttpServletRequest request) {\n    int id = Integer.parseInt(request.getParameter(\"id\"));\n    stmt.executeQuery(\"SELECT * FROM u WHERE id = \" + id);\n  }\n}\n"),
    ("A.cs", "class C {\n  public IActionResult H() {\n    var id = Request.Query[\"id\"];\n    var cmd = new SqlCommand(\"SELECT * FROM u WHERE id = @id\", conn);\n    cmd.Parameters.AddWithValue(\"@id\", id);\n    return Ok();\n  }\n}\n"),
    ("A.cs", "class C {\n  public IActionResult H([FromQuery] int id) {\n    var cmd = new SqlCommand(\"SELECT * FROM u WHERE id = \" + id, conn);\n    return Ok();\n  }\n}\n"),
    ("a.php", "<?php\n$id = intval($_GET['id']);\n$r = mysqli_query($conn, \"SELECT * FROM u WHERE id = $id\");\n"),
    ("a.php", "<?php\necho htmlspecialchars($_GET['name']);\n"),
    ("a.php", "<?php\nsystem('ping ' . escapeshellarg($_GET['h']));\n"),
    ("a.php", "<?php\ninclude __DIR__ . '/header.php';\n"),
]


@pytest.mark.parametrize(("name", "vuln", "code"), POS, ids=[f"{n}:{v}:{i}" for i, (n, v, _) in enumerate(POS)])
def test_positive(name, vuln, code) -> None:
    findings = run(name, code)
    assert vuln in [f.extra["vuln_class"] for f in findings], [f.extra["vuln_class"] for f in findings]
    f = next(x for x in findings if x.extra["vuln_class"] == vuln)
    assert f.confidence == "potential" and f.extra["analysis"] == "lexical"
    assert f.trace[0].kind == "source" and f.trace[-1].kind == "sink"


@pytest.mark.parametrize(("name", "code"), NEG, ids=[f"{n}:{i}" for i, (n, _) in enumerate(NEG)])
def test_negative(name, code) -> None:
    findings = run(name, code)
    assert findings == [], [(f.extra["vuln_class"], f.line, f.code) for f in findings]


# Shapes found validating against OWASP Juice Shop (2026-12-11).
JS_POS = [
    # destructured request in a handler factory: `return ({ params }: Request, res) => {`
    ("a.ts", "path_traversal", "export function serveKeyFiles () {\n  return ({ params }: Request, res: Response, next: NextFunction) => {\n"
                               "    const file = params.file\n    res.sendFile(path.resolve('keys/', file))\n  }\n}\n"),
    ("a.ts", "open_redirect", "export function go () {\n  return ({ query }: Request, res: Response) => {\n    const to: string = query.to as string\n"
                              "    res.redirect(to)\n  }\n}\n"),
    # tainted data reaches code through a vm sandbox whose literal code evaluates it
    ("a.ts", "code_injection", "export function b2b () {\n  return ({ body }: Request, res: Response) => {\n    const data = body.lines || ''\n"
                               "    const sandbox = { safeEval, data }\n    vm.runInContext('safeEval(data)', sandbox)\n  }\n}\n"),
    # a sink on a statement that also opens a callback; a sanitiser in one ternary branch only
    ("a.ts", "nosql_injection", "export function show () {\n  return (req: Request, res: Response) => {\n"
                                "    const id = !enabled ? Number(req.params.id) : trunc(req.params.id, 40)\n"
                                "    db.reviews.find({ $where: 'this.product == ' + id }).then((rows) => {\n      res.json(rows)\n    })\n  }\n}\n"),
    ("a.ts", "nosql_injection", "export function upd () {\n  return (req: Request, res: Response) => {\n"
                                "    db.reviewsCollection.update({ _id: req.body.id }, { $set: { message: req.body.message } })\n  }\n}\n"),
    # a Map lookup between source and sink must not end the function's taint
    ("a.ts", "ssrf", "export function img () {\n  return async (req: Request, res: Response) => {\n    const url = req.body.imageUrl\n"
                     "    const user = sessions.get(req.cookies.token)\n    const r = await fetch(url)\n  }\n}\n"),
    # zip slip: archive entry names through a for...of loop
    ("a.ts", "path_traversal", "async function handle ({ file }: Request, res: Response) {\n  const dir = await unzipper.Open.buffer(file.buffer)\n"
                               "  for (const entry of dir.files) {\n    const name = entry.path\n"
                               "    await pipeline(entry.stream(), fs.createWriteStream('uploads/' + name))\n  }\n}\n"),
    ("a.js", "ssrf", "function research (req, res) {\n  const url = req.query.url + req.query.symbol\n  return needle.get(url, (e, r, body) => res.end(body))\n}\n"),
    ("a.js", "nosql_injection", "function find (req, res) {\n  const threshold = req.query.threshold\n"
                                "  return col.find({ $where: `this.stocks > '${threshold}'` })\n}\n"),
    ("a.ts", "command_injection", "import { spawn } from 'child_process'\nfunction run (req: Request, res: Response) {\n"
                                  "  const [exec, ...args] = req.query.command.split(' ')\n  spawn(exec, args)\n}\n"),
    ("a.ts", "ssti", "function render (req: Request, res: Response) {\n  const text = req.body.toString()\n  return dotT.compile(text)()\n}\n"),
    ("a.ts", "open_redirect", "class A {\n  @Get('goto')\n  @Redirect()\n  async go (@Query('url') url: string) {\n    return { url }\n  }\n}\n"),
    ("a.ts", "xpath_injection", "import xpath from 'xpath'\nfunction q (req: Request, res: Response) {\n  return xpath.select(req.query.xpath, doc)\n}\n"),
    ("a.ts", "sql_injection", "function s (req: Request, res: Response) {\n  const q = `\n    select * from p\n    where n like '%${req.query.name}%'\n  `\n"
                              "  return em.getConnection().execute<Product[]>(q)\n}\n"),
    ("a.js", "prototype_pollution", "const _ = require('lodash')\nfunction upd (req, res) {\n  _.merge(settings, req.body)\n}\n"),
    ("a.js", "prototype_pollution", "function setPath (req, res) {\n  const a = req.body.a\n  const b = req.body.b\n  config[a][b] = req.body.v\n}\n"),
    ("a.js", "regex_dos", "function find (req, res) {\n  const re = new RegExp(req.query.q, 'i')\n  return items.filter(i => re.test(i.name))\n}\n"),
    ("a.js", "regex_dos", "function find (req, res) {\n  return names.filter(n => n.match(req.query.q))\n}\n"),
    ("a.js", "email_injection", "function send (req, res) {\n  let raw = ''\n  raw += `Subject: ${req.query.subject}\\n`\n  return transport.sendRaw(raw)\n}\n"),
    ("a.js", "email_injection", "const nodemailer = require('nodemailer')\nfunction send (req, res) {\n  transporter.sendMail({ to: req.body.to, subject: 'Hi', text: 'x' })\n}\n"),
    ("a.ts", "xxe", "function upload ({ file }: Request, res: Response) {\n  const doc = libxml.parseXml(file.buffer.toString(), { noent: true })\n}\n"),
]
JS_NEG = [
    ("a.js", "function upd (req, res) {\n  for (const key of Object.keys(req.body)) {\n    if (key === '__proto__' || key === 'constructor') continue\n    _.set(settings, key, req.body[key])\n  }\n}\n"),
    ("a.js", "function find (req, res) {\n  const re = new RegExp(escapeRegExp(req.query.q), 'i')\n  return items.filter(i => re.test(i.name))\n}\n"),
    ("a.js", "function send (req, res) {\n  const subject = req.query.subject.replace(/[\\r\\n]+/g, ' ')\n  let raw = `Subject: ${subject}\\n`\n  return transport.sendRaw(raw)\n}\n"),
    ("a.js", "function g (req, res) {\n  const m = {}\n  m[1][2] = req.body.v\n  data['a']['b'] = 1\n}\n"),

    ("a.ts", "class A {\n  @Get(':id')\n  async one (@Param('id') id: string) {\n    return this.usersService.findOne(id)\n  }\n}\n"),
    ("a.ts", "import { spawn } from 'child_process'\nfunction run (req: Request, res: Response) {\n  spawn('ls', [req.query.dir])\n}\n"),

    ("a.ts", "export function me () {\n  return (req: Request, res: Response) => {\n    const user = authenticatedUsers.get(req.cookies.token)\n"
             "    res.json(user)\n  }\n}\n"),
    ("a.ts", "export function card () {\n  return async (req: Request, res: Response) => {\n"
             "    const c = await CardModel.findOne({ where: { id: req.params.id, UserId: req.body.UserId } })\n  }\n}\n"),
    ("a.ts", "export function fix () {\n  return (req: Request, res: Response) => {\n    const sel = req.body.selected\n"
             "    const info = infos.fixes.find(({ id }: { id: number }) => id === sel + 1)\n  }\n}\n"),
    ("a.ts", "function save (req: Request, res: Response) {\n  const buffer = req.file.buffer\n  fs.writeFile('uploads/avatar.png', buffer)\n}\n"),
    ("a.ts", "function parse (req: Request, res: Response) {\n  const sandbox = { libxml2, data: req.body.xml }\n"
             "  vm.runInContext('libxml2.parse(data)', sandbox)\n}\n"),
    ("a.ts", "function both (req: Request, res: Response) {\n  const id = flag ? Number(req.params.id) : parseInt(req.params.id, 10)\n"
             "  db.query(`SELECT * FROM t WHERE id = ${id}`)\n}\n"),
]


@pytest.mark.parametrize(("name", "vuln", "code"), JS_POS, ids=[f"{v}:{i}" for i, (_, v, _) in enumerate(JS_POS)])
def test_js_handler_shapes_positive(name, vuln, code) -> None:
    findings = run(name, code)
    assert vuln in [f.extra["vuln_class"] for f in findings], [(f.extra["vuln_class"], f.line) for f in findings]


@pytest.mark.parametrize(("name", "code"), JS_NEG, ids=[str(i) for i in range(len(JS_NEG))])
def test_js_handler_shapes_negative(name, code) -> None:
    findings = run(name, code)
    assert findings == [], [(f.extra["vuln_class"], f.line, f.code) for f in findings]


def test_snakeyaml_load_through_a_variable_is_deserialization_unless_a_safe_constructor_is_used(tmp_path: Path) -> None:
    risky = """import org.yaml.snakeyaml.Yaml;
import org.springframework.web.bind.annotation.*;

@RestController
public class Y {
    @PostMapping("/parse")
    public Object parse(@RequestBody String text) {
        Yaml yaml = new Yaml();
        return yaml.load(text);
    }
}
"""
    (tmp_path / "Y.java").write_text(risky, encoding="utf-8")
    from app.codeguard.inventory import build_inventory
    assert [f.line for f in analyze(build_inventory(tmp_path).files) if f.extra["vuln_class"] == "deserialization"] == [9]
    (tmp_path / "Y.java").write_text(risky.replace("new Yaml()", "new Yaml(new SafeConstructor())"), encoding="utf-8")
    assert [f for f in analyze(build_inventory(tmp_path).files) if f.extra["vuln_class"] == "deserialization"] == []


def test_a_method_declared_and_closed_on_one_line_still_passes_its_argument_on(tmp_path: Path) -> None:
    (tmp_path / "Svc.java").write_text("""import org.springframework.jdbc.core.JdbcTemplate;
public class Svc {
    private JdbcTemplate jdbc;
    public Object lookup(String value) {
        return jdbc.queryForList("SELECT * FROM t WHERE e = '" + value + "'");
    }
}
""", encoding="utf-8")
    (tmp_path / "Ctl.java").write_text("""import org.springframework.web.bind.annotation.*;
@RestController
public class Ctl {
    private Svc service;
    @GetMapping("/lookup")
    public Object lookup(@RequestParam("value") String value) { return service.lookup(value); }
}
""", encoding="utf-8")
    from app.codeguard.inventory import build_inventory
    found = [(f.path, f.line) for f in analyze(build_inventory(tmp_path).files) if f.extra["vuln_class"] == "sql_injection"]
    assert ("Svc.java", 5) in found


def test_two_identical_sink_lines_in_one_file_stay_two_findings() -> None:
    text = """import jakarta.servlet.http.HttpServletRequest;
public class S {
    public Object a(HttpServletRequest request) {
        String q = request.getParameter("q");
        String sql = "SELECT * FROM t WHERE x = " + q;
        return jdbc.queryForList(sql);
    }
    public Object b(HttpServletRequest request) {
        String q = request.getParameter("q");
        String sql = "SELECT * FROM t WHERE y = " + q;
        return jdbc.queryForList(sql);
    }
}
"""
    found = analyze([SourceFile("S.java", "java", text, len(text))])
    assert sorted(f.line for f in found) == [6, 11]
    assert len({f.fingerprint for f in found}) == 2
