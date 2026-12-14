"""Kotlin support in the lexical taint engine (capped at 'potential')."""

from __future__ import annotations

from pathlib import Path

from app.codeguard import engine
from app.codeguard.inventory import build_inventory
from app.codeguard.taint_lexical import analyze

VULN = """package demo

import org.springframework.web.bind.annotation.*

@RestController
class UserController(private val jdbc: JdbcTemplate) {

    @GetMapping("/user")
    fun show(@RequestParam id: String, @RequestParam name: String, @RequestParam file: String): String {
        jdbc.queryForObject("SELECT * FROM users WHERE id = " + id, String::class.java)
        jdbc.query("SELECT * FROM users WHERE name = '$name'", mapper)
        Runtime.getRuntime().exec("ls " + name)
        val f = File("/srv/" + file)
        val u = URL(name)
        return id
    }

    @GetMapping("/go")
    fun go(request: HttpServletRequest, response: HttpServletResponse) {
        val next = request.getParameter("next")
        response.sendRedirect(next)
        val q = request.getParameter("q")
        response.writer.getWriter().println(q)
    }
}
"""

SAFE = """package demo

@RestController
class UserController(private val jdbc: JdbcTemplate) {

    @GetMapping("/user")
    fun show(@RequestParam id: Int, @RequestParam name: String, @RequestParam file: String): String {
        jdbc.queryForObject("SELECT * FROM users WHERE id = ?", String::class.java, id)
        jdbc.queryForObject("SELECT * FROM users WHERE name = ?", String::class.java, name)
        val n = name.toInt()
        jdbc.query("SELECT * FROM t WHERE n = " + n, mapper)
        val f = File("/srv/" + FilenameUtils.getName(file))
        // jdbc.query("select " + name, mapper)
        return "ok"
    }
}
"""

KTOR = """fun Route.api() {
    get("/item") {
        val id = call.parameters["id"]
        db.exec("select * from items where id = " + id)
        val target = call.request.queryParameters["to"]
        call.respondRedirect(target)
    }
}
"""


def _write(root: Path, name: str, text: str) -> None:
    (root / name).write_text(text, encoding="utf-8")


def test_kotlin_files_are_inventoried_and_no_longer_unsupported(tmp_path: Path) -> None:
    _write(tmp_path, "A.kt", VULN)
    _write(tmp_path, "x.dart", "fn main() {}\n")
    cov = build_inventory(tmp_path).coverage()
    assert "kotlin" in cov["languages"]
    assert cov["unsupported_source_files"] == {"dart": 1}


def test_kotlin_spring_controller_reports_each_class_as_potential_only(tmp_path: Path) -> None:
    _write(tmp_path, "A.kt", VULN)
    findings = analyze(build_inventory(tmp_path).files)
    by_class = {f.extra["vuln_class"]: f.line for f in findings}
    assert {"sql_injection", "command_injection", "path_traversal", "ssrf", "open_redirect", "xss"} <= set(by_class)
    assert by_class["sql_injection"] in (10, 11) and by_class["command_injection"] == 12
    assert all(f.confidence == "potential" and f.extra["analysis"] == "lexical" for f in findings)


def test_kotlin_string_template_in_sql_is_not_treated_as_a_safe_literal(tmp_path: Path) -> None:
    _write(tmp_path, "A.kt", VULN)
    lines = {f.line for f in analyze(build_inventory(tmp_path).files) if f.extra["vuln_class"] == "sql_injection"}
    assert 11 in lines  # "... '$name'" interpolates the parameter


def test_kotlin_sanitised_parameterised_and_commented_code_is_quiet(tmp_path: Path) -> None:
    _write(tmp_path, "A.kt", SAFE)
    assert [(f.extra["vuln_class"], f.line) for f in analyze(build_inventory(tmp_path).files)] == []


def test_kotlin_ktor_sources_and_sinks(tmp_path: Path) -> None:
    _write(tmp_path, "Api.kt", KTOR)
    classes = {f.extra["vuln_class"] for f in analyze(build_inventory(tmp_path).files)}
    assert {"sql_injection", "open_redirect"} <= classes


def test_kotlin_taint_does_not_leak_between_functions(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "A.kt",
        'class A {\n    fun one(request: HttpServletRequest) {\n        val x = request.getParameter("x")\n    }\n'
        '    fun two() {\n        jdbc.query("select " + x, m)\n    }\n}\n',
    )
    assert analyze(build_inventory(tmp_path).files) == []


def test_kotlin_runs_through_the_full_engine_without_failed_engines(tmp_path: Path) -> None:
    _write(tmp_path, "A.kt", VULN)
    res = engine.run_scan(tmp_path, list(engine.ALL_ENGINES), checkpoint=lambda: None)
    assert res.failed_engines == []
    assert any(f.rule_id == "CG-LX-SQLI" and f.path == "A.kt" for f in res.findings)


def test_kotlin_dollar_interpolation_is_tracked_when_the_name_is_not_in_the_sql_text(tmp_path: Path) -> None:
    """Regression: `$term` used to match only when the word `term` also appeared in the literal."""
    _write(
        tmp_path,
        "S.kt",
        '@GetMapping("/s")\nfun s(@RequestParam term: String): List<Row> {\n'
        "    return jdbc.query(\"SELECT * FROM t WHERE c = '$term'\", mapper)\n}\n",
    )
    findings = analyze(build_inventory(tmp_path).files)
    assert [(f.extra["vuln_class"], f.line) for f in findings] == [("sql_injection", 3)]


SPRING_KOTLIN = """package demo

import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.*

@RestController
class HelloController {

  @GetMapping("/greet")
  fun greet(@RequestParam("username") username: String): String {
    return "Greetings ${username}!"
  }

  @GetMapping("/plain")
  fun plain(): String {
    return "ok"
  }

  @GetMapping("/debug")
  fun debug(@RequestParam("url") url: String): ResponseEntity<String> {
    val headers = HttpHeaders()
    headers.add("Location", url)
    return ResponseEntity(headers, HttpStatus.FOUND)
  }

  @GetMapping("/render")
  fun render(@RequestParam("name") name: String): ResponseEntity<String> {
    val out = StringBuilder().append("<h1>Hello, ").append("$name").append("</h1>").toString()
    return ResponseEntity(out, HttpStatus.OK)
  }
}
"""


def test_spring_kotlin_string_body_and_location_header_are_sinks(tmp_path: Path) -> None:
    _write(tmp_path, "HelloController.kt", SPRING_KOTLIN)
    found = {(f.extra["vuln_class"], f.line) for f in analyze(build_inventory(tmp_path).files)}
    assert ("xss", 13) in found  # a String returned from a @RestController is the page
    assert ("xss", 31) in found  # ResponseEntity(out, OK) with the reflected name
    assert ("open_redirect", 24) in found  # headers.add("Location", url)
    assert not any(v == "xss" and line in (18, 25) for v, line in found)  # a constant, and a redirect (no body)
