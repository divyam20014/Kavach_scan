"""PHP router libraries, hand-made route tables and `switch ($_GET['page'])` dispatch."""

from __future__ import annotations

from pathlib import Path

from app.codeguard.api_security import analyze as api_analyze
from app.codeguard.inventory import build_inventory


def _eps(tmp_path: Path, files: dict[str, str]):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    eps, _ = api_analyze(build_inventory(tmp_path).files)
    return {(e.method, e.path): e for e in eps}


SLIM = """<?php
$app = new \\Slim\\App();
$app->get('/users/{id}', 'UserController:show');
$app->post('/users', [UserController::class, 'create']);
$app->map(['GET', 'POST'], '/search', 'SearchController@run');
$app->group('/admin', function () use ($app) {
    $app->get('/stats', 'AdminController:stats');
})->add(new AuthMiddleware());
$app->get('/health', function ($req, $res) { return $res; });
"""

CONTROLLERS = """<?php
class UserController {
    public function show($req, $res, $args) { return $args['id']; }
    public function create($req, $res) { return 1; }
}
class AdminController { public function stats() { return 1; } }
class SearchController { public function run() { return $_GET['q']; } }
"""


def test_router_calls_with_verbs_groups_and_middleware(tmp_path: Path) -> None:
    by = _eps(tmp_path, {"public/index.php": SLIM, "src/Controllers.php": CONTROLLERS})
    assert ("GET", "/users/{id}") in by and by[("GET", "/users/{id}")].handler.endswith("UserController@show")
    assert ("POST", "/users") in by and by[("POST", "/users")].handler.endswith("UserController@create")
    assert ("GET", "/search") in by and ("POST", "/search") in by
    assert by[("GET", "/admin/stats")].auth == "required"
    assert by[("GET", "/users/{id}")].auth != "required"
    assert ("GET", "/health") in by


def test_flight_and_fat_free_route_strings_carry_their_verb(tmp_path: Path) -> None:
    by = _eps(tmp_path, {"index.php": "<?php\nFlight::route('POST /login', 'Auth->login');\n$f3->route('GET /items/@id', 'Items->show');\n"})
    assert ("POST", "/login") in by and by[("POST", "/login")].handler.endswith("Auth@login")
    assert any(m == "GET" and p.startswith("/items/") for m, p in by)


def test_route_arrays_need_controller_shaped_handlers(tmp_path: Path) -> None:
    by = _eps(tmp_path, {
        "routes.php": "<?php\nreturn [\n  'GET /orders' => 'OrderController@index',\n  '/orders/new' => [OrderController::class, 'create'],\n"
                      "  '/tmp' => 'scratch',\n];\n",
    })
    assert ("GET", "/orders") in by and ("ANY", "/orders/new") in by
    assert not any(p == "/tmp" for _, p in by)


def test_switch_on_a_request_parameter_makes_a_route_per_case(tmp_path: Path) -> None:
    by = _eps(tmp_path, {
        "index.php": "<?php\nsession_start();\n$page = $_GET['page'];\nswitch ($page) {\n  case 'login':\n    include 'login.php';\n    break;\n"
                     "  case 'profile':\n    if (!isset($_SESSION['uid'])) { header('Location: index.php?page=login'); exit; }\n    include 'profile.php';\n    break;\n}\n",
        "login.php": "<?php\n$u = $_POST['user'];\n",
        "profile.php": "<?php\n$id = $_GET['id'];\n",
    })
    assert ("ANY", "/index.php?page=login") in by and ("ANY", "/index.php?page=profile") in by
    assert by[("ANY", "/index.php?page=profile")].auth == "required" and by[("ANY", "/index.php?page=login")].auth != "required"
    assert by[("ANY", "/index.php?page=login")].includes == ("login.php",)
