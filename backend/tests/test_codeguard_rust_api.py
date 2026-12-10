"""Rust route inventory: actix-web, Rocket and axum."""

from __future__ import annotations

from pathlib import Path

from app.codeguard.api_security import analyze
from app.codeguard.inventory import build_inventory

ACTIX = """use actix_web::{get, post, delete, web, App, HttpServer, HttpResponse};
use actix_web_httpauth::middleware::HttpAuthentication;

#[get("/health")]
async fn health() -> HttpResponse { HttpResponse::Ok().finish() }

#[post("/login")]
async fn login(body: web::Json<Login>) -> HttpResponse { HttpResponse::Ok().finish() }

#[get("/users/{id}")]
async fn get_user(path: web::Path<i64>, user: AuthUser) -> HttpResponse {
    let id = path.into_inner();
    db.find(id);
    HttpResponse::Ok().finish()
}

#[delete("/users/{id}")]
async fn delete_user(path: web::Path<i64>, admin: AdminUser) -> HttpResponse {
    HttpResponse::Ok().finish()
}

#[get("/items")]
async fn items() -> HttpResponse { HttpResponse::Ok().finish() }

fn main() {
    HttpServer::new(|| {
        App::new()
            .service(health)
            .service(login)
            .service(
                web::scope("/api")
                    .wrap(HttpAuthentication::bearer(validator))
                    .service(get_user)
                    .service(delete_user),
            )
            .service(web::scope("/catalog").service(items))
    });
}
"""

ROCKET = """#[macro_use] extern crate rocket;

#[get("/<id>")]
fn show(id: i64, user: User) -> String { format!("{}", id) }

#[get("/open")]
fn open() -> &'static str { "hi" }

#[launch]
fn rocket() -> _ {
    rocket::build().mount("/orders", routes![show, open])
}
"""

AXUM = """use axum::{routing::{get, post}, Router, middleware};

async fn health() -> &'static str { "ok" }
async fn list(State(db): State<Db>) -> Json<Vec<Item>> { Json(vec![]) }
async fn show(claims: Claims, Path(id): Path<i64>) -> Json<Item> { Json(db.find(id)) }
async fn remove(Path(id): Path<i64>) {}
async fn stats() {}

fn admin_routes() -> Router {
    Router::new()
        .route("/stats", get(stats))
        .route_layer(middleware::from_fn(require_admin))
}

pub fn app() -> Router {
    let api = Router::new()
        .route("/items", get(list))
        .route("/items/:id", get(show).delete(remove))
        .layer(middleware::from_fn(auth_middleware));
    Router::new()
        .route("/health", get(health))
        .nest("/api", api)
        .nest("/admin", admin_routes())
}
"""


def _eps(tmp_path: Path, files: dict[str, str]):  # type: ignore[no-untyped-def]
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    eps, _ = analyze(build_inventory(tmp_path).files)
    return {(e.method, e.path): e for e in eps}


def test_actix_attribute_routes_get_scope_prefixes(tmp_path: Path) -> None:
    eps = _eps(tmp_path, {"main.rs": ACTIX})
    assert {("GET", "/health"), ("POST", "/login"), ("GET", "/api/users/{id}"), ("DELETE", "/api/users/{id}"),
            ("GET", "/catalog/items")} == set(eps)
    assert eps[("GET", "/api/users/{id}")].params == ("id",)
    assert all(e.framework == "actix-web" for e in eps.values())


def test_actix_scope_wrap_extractors_and_public_routes(tmp_path: Path) -> None:
    eps = _eps(tmp_path, {"main.rs": ACTIX})
    assert eps[("GET", "/api/users/{id}")].auth == "required"
    assert eps[("DELETE", "/api/users/{id}")].authz == "role-check"
    assert eps[("GET", "/catalog/items")].auth == "none-detected"
    assert eps[("GET", "/health")].auth == "public" and eps[("POST", "/login")].auth == "public"


def test_rocket_mount_prefix_and_request_guard(tmp_path: Path) -> None:
    eps = _eps(tmp_path, {"main.rs": ROCKET})
    assert set(eps) == {("GET", "/orders/<id>"), ("GET", "/orders/open")}
    assert eps[("GET", "/orders/<id>")].auth == "required" and eps[("GET", "/orders/<id>")].params == ("id",)
    assert eps[("GET", "/orders/open")].auth == "none-detected"
    assert all(e.framework == "rocket" for e in eps.values())


def test_axum_nested_routers_layers_and_extractors(tmp_path: Path) -> None:
    eps = _eps(tmp_path, {"app.rs": AXUM})
    assert set(eps) == {("GET", "/health"), ("GET", "/api/items"), ("GET", "/api/items/:id"),
                        ("DELETE", "/api/items/:id"), ("GET", "/admin/stats")}
    assert all(e.framework == "axum" for e in eps.values())
    assert eps[("GET", "/api/items")].auth == "required"  # .layer(from_fn(auth_middleware)) on the nested router
    assert eps[("DELETE", "/api/items/:id")].auth == "required"
    assert eps[("GET", "/api/items/:id")].params == ("id",)
    assert eps[("GET", "/admin/stats")].authz == "role-check"
    assert eps[("GET", "/health")].auth == "public"


def test_rust_missing_handler_is_reported_and_non_route_calls_are_ignored(tmp_path: Path) -> None:
    src = ('use axum::Router;\nfn app() -> Router {\n    Router::new().route("/ghost", get(nowhere))\n}\n'
           'fn other() { let r = cache.route("/x", get(1)); }\n')
    eps = _eps(tmp_path, {"a.rs": src})
    assert "handler function not found in the uploaded source" in eps[("GET", "/ghost")].notes
    assert all(path != "/x" for _, path in eps)
