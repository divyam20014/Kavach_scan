"""C++ HTTP-library route inventories: cpp-httplib, Crow and Drogon."""

from __future__ import annotations

from pathlib import Path

from app.codeguard.api_security import analyze
from app.codeguard.inventory import build_inventory

HTTPLIB = """#include "httplib.h"
int main() {
  httplib::Server svr;
  svr.Get("/health", [](const httplib::Request&, httplib::Response& res) { res.set_content("ok", "text/plain"); });
  svr.Post("/login", [](const httplib::Request& req, httplib::Response& res) {
    auto u = req.get_param_value("u");
  });
  svr.Get("/reports", [](const httplib::Request& req, httplib::Response& res) {
    if (!req.has_header("Authorization")) { res.status = 401; return; }
    res.set_content("x", "text/plain");
  });
  svr.Get("/items", [](const httplib::Request& req, httplib::Response& res) {
    res.set_content("x", "text/plain");
  });
  svr.listen("0.0.0.0", 8080);
}
"""

CROW = """#include "crow.h"
int main() {
  crow::App<AuthMiddleware> app;
  CROW_ROUTE(app, "/users/<int>")([](int id) { return "x"; });
  CROW_ROUTE(app, "/items").methods("POST"_method)([](const crow::request& req) { return "ok"; });
  app.port(18080).run();
}
"""

CROW_OPEN = CROW.replace("crow::App<AuthMiddleware>", "crow::App<>")

DROGON_H = """class UserController : public drogon::HttpController<UserController> {
 public:
  METHOD_LIST_BEGIN
  ADD_METHOD_TO(UserController::getOne, "/users/{1}", Get, "AuthFilter");
  ADD_METHOD_TO(UserController::remove, "/users/{1}", Delete, "AuthFilter", "AdminFilter");
  ADD_METHOD_TO(UserController::list, "/users", Get);
  METHOD_LIST_END
};
"""

DROGON_CC = """void UserController::getOne(const HttpRequestPtr& req, std::function<void(const HttpResponsePtr&)>&& cb, int id) {
  cb(HttpResponse::newHttpResponse());
}
void UserController::remove(const HttpRequestPtr& req, std::function<void(const HttpResponsePtr&)>&& cb, int id) {
  cb(HttpResponse::newHttpResponse());
}
"""


def _eps(root: Path, files: dict[str, str]):  # type: ignore[no-untyped-def]
    for name, text in files.items():
        (root / name).write_text(text, encoding="utf-8")
    eps, _ = analyze(build_inventory(root).files)
    return {(e.method, e.path): e for e in eps}


def test_httplib_routes_and_header_checks(tmp_path: Path) -> None:
    eps = _eps(tmp_path, {"main.cpp": HTTPLIB})
    assert set(eps) == {("GET", "/health"), ("POST", "/login"), ("GET", "/reports"), ("GET", "/items")}
    assert all(e.framework == "cpp-httplib" for e in eps.values())
    assert eps[("GET", "/reports")].auth == "required"
    assert eps[("GET", "/items")].auth == "none-detected"
    assert eps[("GET", "/health")].auth == "public" and eps[("POST", "/login")].auth == "public"


def test_crow_routes_methods_and_authentication_middleware(tmp_path: Path) -> None:
    eps = _eps(tmp_path, {"main.cpp": CROW})
    assert set(eps) == {("GET", "/users/:param"), ("POST", "/items")}
    assert all(e.framework == "crow" and e.auth == "required" for e in eps.values())  # crow::App<AuthMiddleware>
    d = tmp_path / "open"
    d.mkdir()
    open_eps = _eps(d, {"main.cpp": CROW_OPEN})
    assert all(e.auth == "none-detected" for e in open_eps.values())


def test_drogon_filters_and_controller_implementation(tmp_path: Path) -> None:
    eps = _eps(tmp_path, {"UserController.h": DROGON_H, "UserController.cc": DROGON_CC})
    assert set(eps) == {("GET", "/users/:param"), ("DELETE", "/users/:param"), ("GET", "/users")}
    assert all(e.framework == "drogon" for e in eps.values())
    assert eps[("GET", "/users/:param")].auth == "required"
    assert eps[("DELETE", "/users/:param")].authz == "role-check"
    assert eps[("GET", "/users")].auth == "none-detected"
    assert "UserController::getOne" in eps[("GET", "/users/:param")].handler
    assert "handler function not found in the uploaded source" in eps[("GET", "/users")].notes


def test_non_http_cpp_code_yields_no_routes(tmp_path: Path) -> None:
    src = 'int main() {\n  cache.Get("/not-a-route", 1);\n  return 0;\n}\n'
    assert _eps(tmp_path, {"a.cpp": src}) == {}
