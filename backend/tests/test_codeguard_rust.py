"""Rust support in the lexical taint engine (capped at 'potential')."""

from __future__ import annotations

from pathlib import Path

from app.codeguard import engine
from app.codeguard.inventory import build_inventory
from app.codeguard.taint_lexical import analyze

VULN = """use actix_web::{web, HttpResponse};

async fn show(q: web::Query<Params>, pool: web::Data<Pool>) -> HttpResponse {
    let id = q.id.clone();
    sqlx::query(&format!("SELECT * FROM users WHERE id = {}", id)).fetch_one(&pool).await;
    let name = q.name.clone();
    Command::new("sh").arg(format!("ls {}", name)).output();
    let f = File::open(format!("/srv/{}", q.file));
    let body = reqwest::get(&q.url).await;
    Redirect::to(&q.next);
    HttpResponse::Ok().body("x")
}
"""

SAFE = """async fn show(q: web::Query<Params>, path: web::Path<i64>) -> HttpResponse {
    let id: i64 = q.id.parse::<i64>().unwrap();
    sqlx::query("SELECT * FROM users WHERE id = $1").bind(id).fetch_one(&pool).await;
    sqlx::query(&format!("SELECT * FROM t WHERE n = {}", id)).fetch_one(&pool).await;
    let f = File::open(Path::new(&q.file).file_name().unwrap());
    // sqlx::query(&format!("select {}", q.name))
    let n = path.into_inner();
    sqlx::query(&format!("select {}", n)).execute(&pool).await;
    HttpResponse::Ok().finish()
}
"""

AXUM = """async fn handler(Query(params): Query<Search>, State(pool): State<Pool>) -> Html<String> {
    let term = params.term;
    sqlx::query(&format!("select * from t where x = '{}'", term)).execute(&pool).await;
    Html(term)
}
"""


def _write(root: Path, name: str, text: str) -> None:
    (root / name).write_text(text, encoding="utf-8")


def test_rust_files_are_inventoried_and_no_longer_unsupported(tmp_path: Path) -> None:
    _write(tmp_path, "main.rs", VULN)
    _write(tmp_path, "x.m", "print(1)\n")
    cov = build_inventory(tmp_path).coverage()
    assert "rust" in cov["languages"]
    assert cov["unsupported_source_files"] == {"objective-c": 1}


def test_rust_actix_handler_reports_each_class_as_potential_only(tmp_path: Path) -> None:
    _write(tmp_path, "main.rs", VULN)
    findings = analyze(build_inventory(tmp_path).files)
    by_class = {f.extra["vuln_class"]: f.line for f in findings}
    assert {"sql_injection", "command_injection", "path_traversal", "ssrf", "open_redirect"} <= set(by_class)
    assert by_class["sql_injection"] == 5 and by_class["command_injection"] == 7
    assert all(f.confidence == "potential" and f.extra["analysis"] == "lexical" for f in findings)


def test_rust_parsed_integer_literal_query_and_commented_code_are_quiet(tmp_path: Path) -> None:
    _write(tmp_path, "main.rs", SAFE)
    assert [(f.extra["vuln_class"], f.line) for f in analyze(build_inventory(tmp_path).files)] == []


def test_rust_axum_destructured_extractor_is_a_source(tmp_path: Path) -> None:
    _write(tmp_path, "h.rs", AXUM)
    classes = {f.extra["vuln_class"] for f in analyze(build_inventory(tmp_path).files)}
    assert {"sql_injection", "xss"} <= classes


def test_rust_taint_does_not_leak_between_functions(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "a.rs",
        "async fn one(q: web::Query<P>) {\n    let x = q.x.clone();\n}\n"
        'async fn two(pool: web::Data<Pool>) {\n    sqlx::query(&format!("select {}", x)).execute(&pool).await;\n}\n',
    )
    assert analyze(build_inventory(tmp_path).files) == []


def test_rust_runs_through_the_full_engine_without_failed_engines(tmp_path: Path) -> None:
    _write(tmp_path, "main.rs", VULN)
    res = engine.run_scan(tmp_path, list(engine.ALL_ENGINES), checkpoint=lambda: None)
    assert res.failed_engines == []
    assert any(f.rule_id == "CG-LX-SQLI" and f.path == "main.rs" for f in res.findings)
