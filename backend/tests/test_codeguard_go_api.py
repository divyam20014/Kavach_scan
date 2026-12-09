"""Go route registrations (gin/echo/chi/mux/net-http) in the API inventory."""

from __future__ import annotations

from pathlib import Path

from app.codeguard.api_security import analyze
from app.codeguard.inventory import build_inventory

MAIN = """package main

import "github.com/gin-gonic/gin"

func main() {
	r := gin.Default()
	r.GET("/health", Health)
	r.POST("/login", Login)
	api := r.Group("/api", AuthMiddleware())
	api.GET("/users/:id", GetUser)
	api.DELETE("/users/:id", DeleteUser)
	admin := api.Group("/admin", RequireAdmin())
	admin.GET("/stats", Stats)
	open := r.Group("/open")
	open.GET("/items", ListItems)
	r.GET("/me", AuthRequired(), Me)
	resp, _ := client.Get("https://example.com/x")
	_ = cache.Get("key")
}
"""

HANDLERS = """package main

func Health(c *gin.Context) { c.JSON(200, gin.H{"ok": true}) }
func Login(c *gin.Context) { c.Status(200) }
func GetUser(c *gin.Context) {
	id := c.Param("id")
	db.First(&user, id)
}
func DeleteUser(c *gin.Context) {
	db.Delete(&User{}, c.Param("id"))
}
func Stats(c *gin.Context) { c.JSON(200, nil) }
func ListItems(c *gin.Context) { c.JSON(200, nil) }
func Me(c *gin.Context) { c.JSON(200, c.GetString("userID")) }
"""


def _eps(tmp_path: Path, files: dict[str, str]):  # type: ignore[no-untyped-def]
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    eps, _ = analyze(build_inventory(tmp_path).files)
    return {(e.method, e.path): e for e in eps}


def test_go_routes_groups_and_params_are_extracted_without_client_calls(tmp_path: Path) -> None:
    eps = _eps(tmp_path, {"main.go": MAIN, "h.go": HANDLERS})
    assert {("GET", "/health"), ("POST", "/login"), ("GET", "/api/users/:id"), ("DELETE", "/api/users/:id"),
            ("GET", "/api/admin/stats"), ("GET", "/open/items"), ("GET", "/me")} == set(eps)
    assert eps[("GET", "/api/users/:id")].params == ("id",)
    assert all(e.framework == "go" for e in eps.values())


def test_go_group_and_route_middleware_count_as_authentication(tmp_path: Path) -> None:
    eps = _eps(tmp_path, {"main.go": MAIN, "h.go": HANDLERS})
    assert eps[("GET", "/api/users/:id")].auth == "required"
    assert eps[("GET", "/me")].auth == "required"
    assert eps[("GET", "/api/admin/stats")].authz == "role-check"


def test_go_public_by_name_and_unprotected_routes_are_distinguished(tmp_path: Path) -> None:
    eps = _eps(tmp_path, {"main.go": MAIN, "h.go": HANDLERS})
    assert eps[("GET", "/health")].auth == "public"
    assert eps[("POST", "/login")].auth == "public"
    assert eps[("GET", "/open/items")].auth == "none-detected"


def test_go_handler_body_is_resolved_and_missing_handler_is_reported(tmp_path: Path) -> None:
    eps = _eps(tmp_path, {"main.go": MAIN + 'func extra() { r.GET("/ghost", Ghost) }\n', "h.go": HANDLERS})
    assert "GetUser" in eps[("GET", "/api/users/:id")].handler
    assert "handler function not found in the uploaded source" in eps[("GET", "/ghost")].notes


def test_go_net_http_method_prefix_and_mux_methods(tmp_path: Path) -> None:
    src = (
        "package main\n\nfunc main() {\n"
        '\tmux.HandleFunc("POST /orders", CreateOrder)\n'
        '\tr.HandleFunc("/pay", Pay).Methods("PUT")\n'
        "}\n"
        "func CreateOrder(w http.ResponseWriter, r *http.Request) {}\n"
        "func Pay(w http.ResponseWriter, r *http.Request) {}\n"
    )
    eps = _eps(tmp_path, {"main.go": src})
    assert ("POST", "/orders") in eps and ("PUT", "/pay") in eps
