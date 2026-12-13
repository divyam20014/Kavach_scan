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


PISTACHE = """#include <pistache/endpoint.h>
void StatsEndpoint::setupRoutes() {
  Routes::Get(router, "/ready", Routes::bind(&StatsEndpoint::ready, this));
  Routes::Post(router, "/users/:id", Routes::bind(&StatsEndpoint::update, this));
}
void StatsEndpoint::update(const Rest::Request& req, Http::ResponseWriter res) {
  auto h = req.headers().tryGet<Http::Header::Authorization>();
  if (!h) { res.send(Http::Code::Unauthorized); return; }
}
"""

OATPP = """class UserController : public oatpp::web::server::api::ApiController {
  ENDPOINT("GET", "/users/{id}", getUser, PATH(Int32, id)) {
    return createResponse(Status::CODE_200, "x");
  }
  ENDPOINT("POST", "/admin", admin, AUTHORIZATION(std::shared_ptr<DefaultBasicAuthorizationObject>, authObject)) {
    return createResponse(Status::CODE_200, "x");
  }
};
"""

OBJC = """#import "GCDWebServer.h"
void setup(GCDWebServer *server) {
  [server addHandlerForMethod:@"GET" path:@"/status" requestClass:[GCDWebServerRequest class]
        processBlock:^GCDWebServerResponse *(GCDWebServerRequest *request) {
    return [GCDWebServerDataResponse responseWithText:@"ok"];
  }];
  [server addHandlerForMethod:@"POST" path:@"/items" requestClass:[GCDWebServerDataRequest class]
        processBlock:^GCDWebServerResponse *(GCDWebServerRequest *request) {
    NSString *a = [request.headers objectForKey:@"x"];
    return nil;
  }];
}
"""


def test_pistache_routes_with_handler_body(tmp_path: Path) -> None:
    eps = _eps(tmp_path, {"s.cpp": PISTACHE})
    assert set(eps) == {("GET", "/ready"), ("POST", "/users/:id")}
    assert all(e.framework == "pistache" for e in eps.values())
    assert "StatsEndpoint::update" in eps[("POST", "/users/:id")].handler


def test_oatpp_endpoints_and_authorization_parameter(tmp_path: Path) -> None:
    eps = _eps(tmp_path, {"c.cpp": OATPP})
    assert set(eps) == {("GET", "/users/:id"), ("POST", "/admin")}
    assert eps[("POST", "/admin")].auth == "required"
    assert eps[("GET", "/users/:id")].auth == "none-detected"


def test_objc_gcdwebserver_routes(tmp_path: Path) -> None:
    eps = _eps(tmp_path, {"S.m": OBJC})
    assert set(eps) == {("GET", "/status"), ("POST", "/items")}
    assert all(e.framework == "gcdwebserver" for e in eps.values())
    assert eps[("GET", "/status")].auth == "public"  # health-style path
    assert eps[("POST", "/items")].auth == "none-detected"


DISPATCH = """#include "router.h"
struct AdminRoute { const char* path; void (*handler)(int, const HttpRequest&); };
const AdminRoute kAdminRoutes[] = {
    {"/admin/upload", handlers::upload_file},
    {"/whoami", handlers::whoami},
};
void dispatch(int fd, const HttpRequest& req) {
    if (strcmp(req.clean_path, "/status") == 0) {
        handlers::status(fd, req);
        return;
    }
    if (strcmp(req.clean_path, "/logs") == 0) {
        handle_log_viewer(fd, req.raw);
        return;
    }
    if (strncmp(req.clean_path, "/admin/", 7) == 0 || strcmp(req.clean_path, "/whoami") == 0) {
        if (!require_basic_auth(fd, req)) { return; }
        for (const auto& r : kAdminRoutes) { r.handler(fd, req); }
    }
}
"""


def test_hand_written_dispatcher_and_route_table_are_inventoried(tmp_path: Path) -> None:
    (tmp_path / "router.cpp").write_text(DISPATCH, encoding="utf-8")
    eps, findings = analyze(build_inventory(tmp_path).files)
    by = {e.path: e for e in eps}
    assert {"/status", "/logs", "/admin/upload", "/whoami"} <= set(by)
    assert by["/admin/upload"].auth != "none-detected" and by["/whoami"].auth != "none-detected"
    assert by["/logs"].auth == "none-detected"
    assert "/logs" in " ".join(f.message for f in findings if f.rule_id == "CG-AUTHN-001")


def test_routes_in_example_directories_are_listed_but_not_reported(tmp_path: Path) -> None:
    for rel in ("examples/form/src/main.rs", "src/main/kotlin/org/springframework/samples/petclinic/Owners.kt"):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text('use axum::Router;\nfn app() { Router::new().route("/admin/delete", post(del)); }\n' if rel.endswith(".rs")
                     else 'import io.ktor.server.routing.*\nfun Application.m() { routing { delete("/admin/delete") { } } }\n', encoding="utf-8")
    eps, findings = analyze(build_inventory(tmp_path).files)
    assert {e.file for e in eps} >= {"examples/form/src/main.rs"}
    reported = {f.path for f in findings if f.rule_id == "CG-AUTHN-001"}
    assert "examples/form/src/main.rs" not in reported
