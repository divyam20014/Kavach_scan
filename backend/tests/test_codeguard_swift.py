"""Swift support in the lexical taint engine (capped at 'potential')."""

from __future__ import annotations

from pathlib import Path

from app.codeguard import engine
from app.codeguard.inventory import build_inventory
from app.codeguard.taint_lexical import analyze

VULN = """import Vapor

func show(req: Request) throws -> Response {
    let id = req.query["id"] ?? ""
    try db.execute("SELECT * FROM users WHERE id = \\(id)")
    let name = req.query["name"] ?? ""
    let p = Process()
    p.arguments = ["-c", "ls \\(name)"]
    let data = FileManager.default.contents(atPath: "/srv/" + name)
    let target = req.query["url"] ?? ""
    let u = URL(string: target)
    return req.redirect(to: target)
}
"""

SAFE = """func show(req: Request) throws -> Response {
    let id = Int(req.query["id"] ?? "") ?? 0
    try db.execute("SELECT * FROM users WHERE id = \\(id)")
    try db.execute("SELECT 1")
    let f = req.query["file"] ?? ""
    let data = FileManager.default.contents(atPath: URL(fileURLWithPath: f).lastPathComponent)
    // try db.execute("select \\(req.query["x"])")
    return Response(status: .ok)
}
"""

COMMANDLINE = """func main() {
    let target = CommandLine.arguments[1]
    system("ping " + target)
}
"""


def _write(root: Path, name: str, text: str) -> None:
    (root / name).write_text(text, encoding="utf-8")


def test_swift_files_are_inventoried_and_no_longer_unsupported(tmp_path: Path) -> None:
    _write(tmp_path, "a.swift", VULN)
    _write(tmp_path, "x.m", "object A\n")
    cov = build_inventory(tmp_path).coverage()
    assert "swift" in cov["languages"]
    assert cov["unsupported_source_files"] == {"objective-c": 1}


def test_swift_vapor_handler_reports_each_class_as_potential_only(tmp_path: Path) -> None:
    _write(tmp_path, "a.swift", VULN)
    findings = analyze(build_inventory(tmp_path).files)
    by_class = {f.extra["vuln_class"]: f.line for f in findings}
    assert {"sql_injection", "command_injection", "path_traversal", "ssrf", "open_redirect"} <= set(by_class)
    assert by_class["sql_injection"] == 5 and by_class["command_injection"] == 8
    assert all(f.confidence == "potential" and f.extra["analysis"] == "lexical" for f in findings)


def test_swift_numeric_conversion_literal_query_basename_and_comments_are_quiet(tmp_path: Path) -> None:
    _write(tmp_path, "a.swift", SAFE)
    assert [(f.extra["vuln_class"], f.line) for f in analyze(build_inventory(tmp_path).files)] == []


def test_swift_command_line_arguments_reach_system(tmp_path: Path) -> None:
    _write(tmp_path, "m.swift", COMMANDLINE)
    findings = analyze(build_inventory(tmp_path).files)
    assert [(f.extra["vuln_class"], f.line) for f in findings] == [("command_injection", 3)]


def test_swift_taint_does_not_leak_between_functions(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "a.swift",
        'func one(req: Request) {\n    let x = req.query["x"] ?? ""\n}\n'
        'func two() {\n    try db.execute("select \\(x)")\n}\n',
    )
    assert analyze(build_inventory(tmp_path).files) == []


def test_swift_runs_through_the_full_engine_without_failed_engines(tmp_path: Path) -> None:
    _write(tmp_path, "a.swift", VULN)
    res = engine.run_scan(tmp_path, list(engine.ALL_ENGINES), checkpoint=lambda: None)
    assert res.failed_engines == []
    assert any(f.rule_id == "CG-LX-SQLI" and f.path == "a.swift" for f in res.findings)
