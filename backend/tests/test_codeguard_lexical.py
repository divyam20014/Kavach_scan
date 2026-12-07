"""Lexical taint analysis for JS/TS, Java, C#, PHP: positive and negative fixtures."""

from __future__ import annotations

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
