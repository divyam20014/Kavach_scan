"""Kotlin route inventory: Spring annotations and Ktor routing DSL."""

from __future__ import annotations

from pathlib import Path

from app.codeguard.api_security import analyze
from app.codeguard.inventory import build_inventory

SPRING = """package demo

import org.springframework.web.bind.annotation.*

@RestController
@RequestMapping("/api/orders")
class OrderController(private val repo: OrderRepository) {

    @GetMapping("/{id}")
    fun show(@PathVariable id: Long): Order {
        return repo.findById(id)
    }

    @PreAuthorize("hasRole('ADMIN')")
    @DeleteMapping("/{id}")
    fun remove(@PathVariable("id") id: Long) {
        repo.deleteById(id)
    }

    @GetMapping(value = ["/mine"])
    fun mine(principal: Principal) = repo.findByOwner(principal.name)

    @PostMapping
    fun create(@RequestBody body: OrderDto): Order {
        return repo.save(body)
    }
}
"""

SECURITY = """@Configuration
class SecurityConfig {
    @Bean
    fun chain(http: HttpSecurity): SecurityFilterChain {
        http.authorizeHttpRequests { it.requestMatchers("/api/orders/mine").permitAll() }
        return http.build()
    }
}
"""

KTOR = """import io.ktor.server.routing.*
import io.ktor.server.auth.*

fun Application.module() {
    routing {
        get("/health") { call.respondText("ok") }
        post("/login") { call.respondText("token") }
        route("/api") {
            authenticate("jwt") {
                get("/users/{id}") {
                    val id = call.parameters["id"]
                    call.respond(repo.find(id))
                }
                get("/me") {
                    val p = call.principal<JWTPrincipal>()
                    call.respond(p)
                }
                withRole("admin") {
                    delete("/users/{id}") { call.respond(repo.remove(call.parameters["id"])) }
                }
            }
            get("/items") { call.respond(repo.items()) }
        }
    }
}

fun requireAdmin() {
    println("not a route")
}
"""


def _eps(tmp_path: Path, files: dict[str, str]):  # type: ignore[no-untyped-def]
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    eps, _ = analyze(build_inventory(tmp_path).files)
    return {(e.method, e.path): e for e in eps}


def test_kotlin_spring_routes_prefix_params_and_array_paths(tmp_path: Path) -> None:
    eps = _eps(tmp_path, {"OrderController.kt": SPRING})
    assert {("GET", "/api/orders/{id}"), ("DELETE", "/api/orders/{id}"),
            ("GET", "/api/orders/mine"), ("POST", "/api/orders")} == set(eps)
    assert eps[("GET", "/api/orders/{id}")].params == ("id",)
    assert all(e.framework == "spring" for e in eps.values())


def test_kotlin_spring_annotations_principal_and_permit_all(tmp_path: Path) -> None:
    eps = _eps(tmp_path, {"OrderController.kt": SPRING, "SecurityConfig.kt": SECURITY})
    assert eps[("DELETE", "/api/orders/{id}")].authz == "role-check"
    assert eps[("DELETE", "/api/orders/{id}")].auth == "required"
    assert eps[("GET", "/api/orders/mine")].auth == "public"
    assert eps[("POST", "/api/orders")].auth == "none-detected"


def test_ktor_nested_blocks_apply_authentication_and_role(tmp_path: Path) -> None:
    eps = _eps(tmp_path, {"App.kt": KTOR})
    assert {("GET", "/health"), ("POST", "/login"), ("GET", "/api/users/{id}"), ("GET", "/api/me"),
            ("DELETE", "/api/users/{id}"), ("GET", "/api/items")} == set(eps)
    assert all(e.framework == "ktor" for e in eps.values())
    assert eps[("GET", "/api/users/{id}")].auth == "required"
    assert eps[("GET", "/api/users/{id}")].params == ("id",)
    assert eps[("DELETE", "/api/users/{id}")].authz == "role-check"
    assert eps[("GET", "/api/items")].auth == "none-detected"
    assert eps[("GET", "/health")].auth == "public"


def test_ktor_function_definitions_and_non_ktor_files_are_not_routes(tmp_path: Path) -> None:
    eps = _eps(tmp_path, {"App.kt": KTOR, "Other.kt": 'fun f() { cache.get("/x") { 1 } }\n'})
    assert all(path != "/x" for _, path in eps)
    assert len(eps) == 6
