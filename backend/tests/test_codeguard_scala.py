"""Scala support in the lexical taint engine (capped at 'potential')."""

from __future__ import annotations

from pathlib import Path

from app.codeguard import engine
from app.codeguard.inventory import build_inventory
from app.codeguard.taint_lexical import analyze

VULN = """class UserController @Inject()(cc: ControllerComponents, db: Database) extends AbstractController(cc) {
  def show(id: String) = Action { implicit request =>
    val stmt = db.getConnection.createStatement()
    stmt.executeQuery(s"SELECT * FROM users WHERE id = '$id'")
    val name = request.getQueryString("name").getOrElse("")
    Process(Seq("sh", "-c", s"ls $name")).!!
    val f = new File("/srv/" + name)
    val u = new URL(request.getQueryString("url").get)
    Redirect(request.getQueryString("next").get)
  }
}
"""

SAFE = """class C @Inject()(cc: ControllerComponents) extends AbstractController(cc) {
  def show(id: String) = Action { implicit request =>
    val n = id.toInt
    stmt.executeQuery(s"SELECT * FROM users WHERE id = $n")
    SQL("SELECT 1").execute()
    val name = request.getQueryString("f").get
    val f = new File(FilenameUtils.getName(name))
    // stmt.executeQuery(s"select $id")
    Ok("x")
  }
}
"""

SCALATRA = """class Api extends ScalatraServlet {
  get("/del") {
    val id = params("id")
    db.executeUpdate("delete from t where id = " + id)
    val cmd = params.get("cmd").get
    import scala.sys.process._
    cmd.!
  }
}
"""


def _write(root: Path, name: str, text: str) -> None:
    (root / name).write_text(text, encoding="utf-8")


def test_scala_files_are_inventoried_and_no_longer_unsupported(tmp_path: Path) -> None:
    _write(tmp_path, "A.scala", VULN)
    _write(tmp_path, "b.sc", "val x = 1\n")
    _write(tmp_path, "x.dart", "int x;\n")
    cov = build_inventory(tmp_path).coverage()
    assert cov["languages"]["scala"]["files"] == 2
    assert cov["unsupported_source_files"] == {"dart": 1}


def test_scala_play_action_reports_each_class_as_potential_only(tmp_path: Path) -> None:
    _write(tmp_path, "A.scala", VULN)
    findings = analyze(build_inventory(tmp_path).files)
    by_class = {f.extra["vuln_class"]: f.line for f in findings}
    assert {"sql_injection", "command_injection", "path_traversal", "ssrf", "open_redirect"} <= set(by_class)
    assert by_class["sql_injection"] == 4 and by_class["command_injection"] == 6
    assert all(f.confidence == "potential" and f.extra["analysis"] == "lexical" for f in findings)


def test_scala_numeric_conversion_literal_query_basename_and_comments_are_quiet(tmp_path: Path) -> None:
    _write(tmp_path, "A.scala", SAFE)
    assert [(f.extra["vuln_class"], f.line) for f in analyze(build_inventory(tmp_path).files)] == []


def test_scalatra_params_and_postfix_process_execution(tmp_path: Path) -> None:
    _write(tmp_path, "Api.scala", SCALATRA)
    findings = analyze(build_inventory(tmp_path).files)
    assert sorted((f.extra["vuln_class"], f.line) for f in findings) == [
        ("command_injection", 7), ("sql_injection", 4)]


def test_scala_taint_does_not_leak_between_methods(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "A.scala",
        'class A {\n  def one() = {\n    val x = request.getQueryString("x").get\n  }\n'
        '  def two() = {\n    stmt.executeQuery(s"select $x")\n  }\n}\n',
    )
    assert analyze(build_inventory(tmp_path).files) == []


def test_scala_runs_through_the_full_engine_without_failed_engines(tmp_path: Path) -> None:
    _write(tmp_path, "A.scala", VULN)
    res = engine.run_scan(tmp_path, list(engine.ALL_ENGINES), checkpoint=lambda: None)
    assert res.failed_engines == []
    assert any(f.rule_id == "CG-LX-SQLI" and f.path == "A.scala" for f in res.findings)


def test_scala_ebean_raw_sql_and_play_xpath_sinks(tmp_path: Path) -> None:
    code = ("class C @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n"
            "  def byName(first: String) = Action {\n    val q = \"SELECT * FROM c WHERE n = '\" + first + \"'\"\n"
            "    val raw = RawSqlBuilder.parse(q).create\n    Ok(\"x\")\n  }\n"
            "  def login(user: String) = Action {\n    val x = s\"//u[n='${user}']\"\n    val r = XPath.selectText(x, dom)\n    Ok(r)\n  }\n}\n")
    (tmp_path / "C.scala").write_text(code, encoding="utf-8")
    classes = {f.extra["vuln_class"] for f in analyze(build_inventory(tmp_path).files)}
    assert {"sql_injection", "xpath_injection"} <= classes


def test_scala_helper_returning_request_data_and_match_case_binding(tmp_path: Path) -> None:
    code = ("class C @Inject()(cc: ControllerComponents) extends AbstractController(cc) {\n"
            "  private def readSettings(request: Request[_]): Option[List[String]] = {\n"
            "    val raw = request.headers.get(\"Cookie\")\n    raw match {\n      case Some(v: String) => Some(v.split(\",\").toList)\n      case _ => None\n    }\n  }\n"
            "  def save = Action { implicit request =>\n    readSettings(request) match {\n      case Some(parts) =>\n"
            "        val f = new File(\"./static/\" + parts(0))\n        Ok(\"x\")\n      case _ => BadRequest(\"no\")\n    }\n  }\n}\n")
    (tmp_path / "C.scala").write_text(code, encoding="utf-8")
    assert "path_traversal" in {f.extra["vuln_class"] for f in analyze(build_inventory(tmp_path).files)}
