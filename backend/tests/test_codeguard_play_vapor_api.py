"""Play (conf/routes) and Vapor route inventories."""

from __future__ import annotations

from pathlib import Path

from app.codeguard.api_security import analyze
from app.codeguard.inventory import build_inventory

PLAY_ROUTES = """# Routes
GET     /health               controllers.HomeController.health
POST    /login                controllers.AuthController.login
GET     /users/:id            controllers.UserController.show(id: Long)
DELETE  /users/:id            controllers.UserController.remove(id: Long)
GET     /items                controllers.ItemController.list
"""

PLAY_CONTROLLERS = """class UserController @Inject()(cc: ControllerComponents, authAction: AuthenticatedAction) extends AbstractController(cc) {
  def show(id: Long) = authAction { implicit request =>
    Ok(repo.find(id))
  }
  def remove(id: Long) = authAction.andThen(adminFilter) { implicit request =>
    Ok(repo.delete(id))
  }
}
class ItemController @Inject()(cc: ControllerComponents) extends AbstractController(cc) {
  def list = Action { Ok("x") }
}
"""

VAPOR = """import Vapor

func routes(_ app: Application) throws {
    app.get("health") { req in "ok" }
    app.post("login", use: login)
    let api = app.grouped("api")
    let protected = api.grouped(UserAuthenticator(), User.guardMiddleware())
    protected.get("users", ":id") { req -> User in
        let id = req.parameters.get("id")
        return try await User.find(id, on: req.db)
    }
    protected.group("admin") { admin in
        admin.delete("users", ":id", use: remove)
    }
    api.get("items") { req in "items" }
    let cache = [String: String]()
    cache.get("x")
}

func login(req: Request) throws -> String { "t" }
func remove(req: Request) throws -> HTTPStatus { .ok }
"""


def _eps(root: Path, files: dict[str, str]):  # type: ignore[no-untyped-def]
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    eps, _ = analyze(build_inventory(root).files)
    return {(e.method, e.path): e for e in eps}


def test_play_routes_file_is_read_without_becoming_a_counted_language(tmp_path: Path) -> None:
    (tmp_path / "conf").mkdir()
    (tmp_path / "conf" / "routes").write_text(PLAY_ROUTES, encoding="utf-8")
    (tmp_path / "A.scala").write_text("object A\n", encoding="utf-8")
    cov = build_inventory(tmp_path).coverage()
    assert set(cov["languages"]) == {"scala"}


def test_play_routes_join_to_controller_actions_and_composition(tmp_path: Path) -> None:
    eps = _eps(tmp_path, {"conf/routes": PLAY_ROUTES, "app/controllers/Users.scala": PLAY_CONTROLLERS})
    assert set(eps) == {("GET", "/health"), ("POST", "/login"), ("GET", "/users/:id"), ("DELETE", "/users/:id"),
                        ("GET", "/items")}
    assert all(e.framework == "play" for e in eps.values())
    assert eps[("GET", "/users/:id")].params == ("id",)
    assert eps[("GET", "/users/:id")].auth == "required"
    assert eps[("DELETE", "/users/:id")].authz == "role-check"
    assert eps[("GET", "/items")].auth == "none-detected"
    assert eps[("GET", "/health")].auth == "public"
    assert "handler function not found in the uploaded source" in eps[("GET", "/health")].notes


def test_vapor_groups_middleware_handlers_and_non_route_get_calls(tmp_path: Path) -> None:
    eps = _eps(tmp_path, {"routes.swift": VAPOR})
    assert set(eps) == {("GET", "/health"), ("POST", "/login"), ("GET", "/api/users/:id"),
                        ("DELETE", "/api/admin/users/:id"), ("GET", "/api/items")}
    assert all(e.framework == "vapor" for e in eps.values())
    assert eps[("GET", "/api/users/:id")].auth == "required"
    assert eps[("GET", "/api/users/:id")].params == ("id",)
    assert eps[("DELETE", "/api/admin/users/:id")].auth == "required"  # inherited from the enclosing group
    assert eps[("GET", "/api/items")].auth == "none-detected"
    assert "remove" in eps[("DELETE", "/api/admin/users/:id")].handler


def test_vapor_missing_handler_is_reported(tmp_path: Path) -> None:
    src = 'import Vapor\nfunc routes(_ app: Application) {\n    app.get("a", use: ghost)\n}\n'
    eps = _eps(tmp_path, {"r.swift": src})
    assert "handler function not found in the uploaded source" in eps[("GET", "/a")].notes
