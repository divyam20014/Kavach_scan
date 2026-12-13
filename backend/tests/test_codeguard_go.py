"""Go support in the lexical taint engine (capped at 'potential')."""

from __future__ import annotations

from pathlib import Path

from app.codeguard import engine
from app.codeguard.inventory import build_inventory
from app.codeguard.taint_lexical import analyze

VULN = '''package main

import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"text/template"
)

func handler(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	q := fmt.Sprintf("SELECT * FROM users WHERE id = %s", id)
	db.Query(q)
	name := r.FormValue("name")
	exec.Command("sh", "-c", "echo "+name).Run()
	data, _ := os.ReadFile("/srv/" + r.FormValue("f"))
	http.Get(r.FormValue("u"))
	fmt.Fprintf(w, "<h1>%s</h1>", name)
	http.Redirect(w, r, r.FormValue("next"), 302)
	_ = data
}
'''

SAFE = '''package main

import (
	"fmt"
	"html"
	"net/http"
	"path/filepath"
	"strconv"
)

func handler(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.URL.Query().Get("id"))
	db.Query("SELECT * FROM users WHERE id = ?", id)
	rows, _ := db.Query("SELECT * FROM t WHERE n = ?", r.FormValue("n"))
	name := html.EscapeString(r.FormValue("name"))
	fmt.Fprintf(w, "<h1>%s</h1>", name)
	f := filepath.Base(r.FormValue("f"))
	os.ReadFile("/srv/" + f)
	fmt.Fprintf(w, "failed: %v", err)
	_, _ = rows, id
}
'''


def _write(root: Path, name: str, text: str) -> None:
    (root / name).write_text(text, encoding="utf-8")


def test_go_files_are_inventoried_and_no_longer_listed_unsupported(tmp_path: Path) -> None:
    _write(tmp_path, "main.go", VULN)
    _write(tmp_path, "x.dart", "fn main() {}\n")
    inv = build_inventory(tmp_path)
    cov = inv.coverage()
    assert "go" in cov["languages"]
    assert cov["unsupported_source_files"] == {"dart": 1}


def test_go_vulnerable_handler_reports_each_class_as_potential_only(tmp_path: Path) -> None:
    _write(tmp_path, "main.go", VULN)
    findings = analyze(build_inventory(tmp_path).files)
    classes = {f.extra["vuln_class"] for f in findings}
    assert {"sql_injection", "command_injection", "path_traversal", "ssrf", "xss", "open_redirect"} <= classes
    assert all(f.confidence == "potential" and f.extra["analysis"] == "lexical" for f in findings)
    sqli = next(f for f in findings if f.extra["vuln_class"] == "sql_injection")
    assert sqli.line == 15 and [s.kind for s in sqli.trace][0] == "source"


def test_go_sanitised_and_parameterised_code_is_quiet(tmp_path: Path) -> None:
    _write(tmp_path, "main.go", SAFE)
    assert [(f.extra["vuln_class"], f.line) for f in analyze(build_inventory(tmp_path).files)] == []


def test_go_runs_through_the_full_engine_without_failed_engines(tmp_path: Path) -> None:
    _write(tmp_path, "main.go", VULN)
    res = engine.run_scan(tmp_path, list(engine.ALL_ENGINES), checkpoint=lambda: None)
    assert res.failed_engines == []
    assert any(f.rule_id == "CG-LX-SQLI" and f.path == "main.go" for f in res.findings)


DISPATCH = '''package sinks

import "os/exec"

type Sink struct {
	Name    string
	Handler func(mode string, in string, extra interface{}) (string, int)
}

var sinks = []*Sink{
	{Name: "exec", Handler: runCmd},
	{Name: "safe", Handler: echoOnly},
}

func runCmd(mode string, in string, _ interface{}) (string, int) {
	out, _ := exec.Command("sh", "-c", in).Output()
	return string(out), 200
}

func echoOnly(mode string, in string, _ interface{}) (string, int) {
	out, _ := exec.Command("echo", in).Output()
	return string(out), 200
}
'''

SERVE = '''package server

import "net/http"

func serve(w http.ResponseWriter, r *http.Request, s *Sink) {
	in := r.URL.Query().Get("input")
	data, status := s.Handler("unsafe", in, nil)
	w.WriteHeader(status)
	w.Write([]byte(data))
}
'''


def test_function_registered_in_a_struct_field_and_called_through_it(tmp_path: Path) -> None:
    # go-test-bench: `Handler: execHandler` in a table, `s.Handler(mode, in, ...)` in a dispatcher. `_ interface{}` in the
    # signature must not hide the function either.
    (tmp_path / "sinks").mkdir(exist_ok=True)
    (tmp_path / "server").mkdir(exist_ok=True)
    _write(tmp_path, "sinks/sinks.go", DISPATCH)
    _write(tmp_path, "server/serve.go", SERVE)
    got = [(f.path, f.line, f.extra["vuln_class"]) for f in analyze(build_inventory(tmp_path).files)
           if f.extra.get("interprocedural") == "true"]
    assert got == [("sinks/sinks.go", 16, "command_injection")]


def test_field_that_is_never_called_does_not_make_its_functions_handlers(tmp_path: Path) -> None:
    (tmp_path / "sinks").mkdir(exist_ok=True)
    (tmp_path / "server").mkdir(exist_ok=True)
    _write(tmp_path, "sinks/sinks.go", DISPATCH)
    _write(tmp_path, "server/serve.go", SERVE.replace("s.Handler(", "other(").replace("data, status :=", "data, status :="))
    assert [f for f in analyze(build_inventory(tmp_path).files) if f.extra.get("interprocedural") == "true"] == []


WRAP = '''package common

type Sink struct {
	Handler             func(mode string, in string, extra interface{}) (string, int)
	VulnerableFnWrapper func(opaque interface{}, payload string) (string, error)
}

func GenericHandler(s *Sink) (func(mode string, payload string, opaque interface{}) (string, int), error) {
	return func(mode string, payload string, opaque interface{}) (string, int) {
		res, err := s.VulnerableFnWrapper(opaque, payload)
		if err != nil {
			return "", 500
		}
		return res, 200
	}, nil
}
'''

TABLE = '''package fs

import (
	"os"
	"os/exec"
)

var sink = common.Sink{
	VulnerableFnWrapper: func(_ interface{}, payload string) (string, error) {
		b, err := os.ReadFile(payload)
		return string(b), err
	},
}

var other = common.Sink{VulnerableFnWrapper: runIt}

func runIt(_ interface{}, cmd string) (string, error) {
	out, err := exec.Command("sh", "-c", cmd).Output()
	return string(out), err
}
'''

DISPATCH2 = '''package server

import "net/http"

func serve(w http.ResponseWriter, r *http.Request, s *common.Sink) {
	s.Handler, _ = common.GenericHandler(s)
	in := r.URL.Query().Get("input")
	data, status := s.Handler("unsafe", in, nil)
	w.WriteHeader(status)
	w.Write([]byte(data))
}
'''


def test_closure_returned_by_a_factory_and_inline_closures_in_a_table(tmp_path: Path) -> None:
    # go-test-bench: `s.Handler, err = GenericHandler(s)` returns a closure that calls `s.VulnerableFnWrapper(opaque, payload)`,
    # whose implementations are named functions or closures written inline in the table (one with a blank first parameter).
    for d in ("common", "fs", "server"):
        (tmp_path / d).mkdir()
    _write(tmp_path, "common/wrap.go", WRAP)
    _write(tmp_path, "fs/table.go", TABLE)
    _write(tmp_path, "server/serve.go", DISPATCH2)
    got = sorted((f.path, f.line, f.extra["vuln_class"]) for f in analyze(build_inventory(tmp_path).files)
                 if f.extra.get("interprocedural") == "true")
    assert got == [("fs/table.go", 10, "path_traversal"), ("fs/table.go", 18, "command_injection")]


def test_returned_closure_is_not_a_handler_unless_its_factory_is_assigned_to_a_called_field(tmp_path: Path) -> None:
    for d in ("common", "fs", "server"):
        (tmp_path / d).mkdir()
    _write(tmp_path, "common/wrap.go", WRAP)
    _write(tmp_path, "fs/table.go", TABLE)
    _write(tmp_path, "server/serve.go", DISPATCH2.replace("s.Handler, _ = common.GenericHandler(s)", "_ = s"))
    assert [f for f in analyze(build_inventory(tmp_path).files) if f.extra.get("interprocedural") == "true"] == []


VALUES = '''package app

import (
	"net/http"
	"os/exec"
)

type Runner interface {
	Run(in string) string
}

type shellRunner struct{}

func (shellRunner) Run(in string) string {
	out, _ := exec.Command("sh", "-c", in).Output()
	return string(out)
}

type echoRunner struct{}

func (echoRunner) Run(in string) string {
	return in
}

func runShell(in string) string {
	out, _ := exec.Command("sh", "-c", in).Output()
	return string(out)
}

func noop(in string) string { return "" }

var handlers = map[string]func(string) string{
	"shell": runShell,
	"noop":  noop,
}

func viaMap(w http.ResponseWriter, r *http.Request) {
	in := r.URL.Query().Get("c")
	w.Write([]byte(handlers["shell"](in)))
}

func viaAlias(w http.ResponseWriter, r *http.Request) {
	in := r.URL.Query().Get("c")
	fn := runShell
	fn(in)
}

func viaInterface(w http.ResponseWriter, r *http.Request, rn Runner) {
	in := r.URL.Query().Get("c")
	rn.Run(in)
}
'''


def test_go_functions_held_in_maps_variables_and_interfaces_are_followed(tmp_path: Path) -> None:
    head, rest = VALUES.split("type shellRunner struct{}", 1)
    shell_impl, rest = rest.split("type echoRunner struct{}", 1)
    echo_impl, tail = rest.split("func runShell", 1)
    _write(tmp_path, "app.go", head + "func runShell" + tail)
    _write(tmp_path, "shell.go", 'package app\n\nimport "os/exec"\n\ntype shellRunner struct{}' + shell_impl)
    _write(tmp_path, "echo.go", "package app\n\ntype echoRunner struct{}" + echo_impl)
    got = sorted((f.path, f.line, f.extra["vuln_class"]) for f in analyze(build_inventory(tmp_path).files)
                 if f.extra.get("interprocedural") == "true")
    # runShell's sink is reached from the map call and the alias; shellRunner.Run's from the interface call
    assert [p for p, _, _ in got] == ["app.go", "shell.go"] or {p for p, _, _ in got} == {"app.go", "shell.go"}
    assert all(v == "command_injection" for _, _, v in got)


CALLBACKS = '''package app

import (
	"net/http"
	"os/exec"
)

func runShell(in string) string {
	out, _ := exec.Command("sh", "-c", in).Output()
	return string(out)
}

func noop(in string) string { return "" }

func apply(h func(string) string, in string) string {
	return h(in)
}

var pipeline = []func(string) string{noop, runShell}

func viaArgument(w http.ResponseWriter, r *http.Request) {
	in := r.URL.Query().Get("c")
	w.Write([]byte(apply(runShell, in)))
}

func viaSlice(w http.ResponseWriter, r *http.Request) {
	in := r.URL.Query().Get("c")
	for _, step := range pipeline {
		in = step(in)
	}
	w.Write([]byte(in))
}
'''


def _call_lines(tmp_path: Path, code: str) -> set[int]:
    _write(tmp_path, "app.go", code)
    return {t.line for f in analyze(build_inventory(tmp_path).files) if f.extra.get("interprocedural") == "true"
            for t in f.trace if t.kind == "call"}


def test_go_function_passed_as_an_argument_is_followed(tmp_path: Path) -> None:
    only_arg = CALLBACKS.replace("for _, step := range pipeline {\n\t\tin = step(in)\n\t}\n", "")
    assert _call_lines(tmp_path, only_arg) == {23}


def test_go_functions_kept_in_a_slice_and_called_in_a_loop_are_followed(tmp_path: Path) -> None:
    only_slice = CALLBACKS.replace("apply(runShell, in)", "in")
    assert _call_lines(tmp_path, only_slice) == {29}


def test_go_function_passed_as_argument_but_never_called_is_quiet(tmp_path: Path) -> None:
    code = CALLBACKS.replace("return h(in)", "return in").replace("for _, step := range pipeline {\n\t\tin = step(in)\n\t}\n", "")
    assert _call_lines(tmp_path, code) == set()


INLINE = '''package app

import (
	"net/http"
	"os/exec"
)

func each(items []string, fn func(string)) {
	for _, it := range items {
		fn(it)
	}
}

func withInput(in string, fn func(string) string) string {
	return fn(in)
}

func viaInlineClosure(w http.ResponseWriter, r *http.Request) {
	in := r.URL.Query().Get("c")
	out := withInput(in, func(s string) string {
		o, _ := exec.Command("sh", "-c", s).Output()
		return string(o)
	})
	w.Write([]byte(out))
}

func viaLoopClosure(w http.ResponseWriter, r *http.Request) {
	parts := []string{r.URL.Query().Get("c")}
	each(parts, func(p string) {
		exec.Command("sh", "-c", p).Run()
	})
}

func viaGoroutine(w http.ResponseWriter, r *http.Request) {
	in := r.URL.Query().Get("c")
	go func() {
		exec.Command("sh", "-c", in).Run()
	}()
}

func safe(w http.ResponseWriter, r *http.Request) {
	each([]string{"a"}, func(p string) {
		exec.Command("sh", "-c", p).Run()
	})
}
'''


def test_inline_closures_see_the_enclosing_taint_and_take_it_through_their_parameters(tmp_path: Path) -> None:
    _write(tmp_path, "app.go", INLINE)
    got = {f.line for f in analyze(build_inventory(tmp_path).files) if f.extra["vuln_class"] == "command_injection"}
    assert got == {21, 30, 37}


STRUCT_ROUTES = '''package app

import (
	"net/http"
	"github.com/go-chi/chi/v5"
)

type Handlers struct {
	Admin func(w http.ResponseWriter, r *http.Request)
	Open  http.HandlerFunc
}

func NewHandlers() *Handlers {
	return &Handlers{Admin: adminHandler, Open: func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("open"))
	}}
}

func adminHandler(w http.ResponseWriter, r *http.Request) {
	user := r.Context().Value("user")
	if user == nil {
		http.Error(w, "no", 401)
		return
	}
	w.Write([]byte("admin"))
}

var table = []struct {
	Method  string
	Path    string
	Handler http.HandlerFunc
}{
	{"GET", "/t/status", adminHandler},
	{Method: "POST", Path: "/t/update", Handler: adminHandler},
}

func routes(r chi.Router, h *Handlers) {
	r.Get("/admin", h.Admin)
	r.Get("/open", h.Open)
	for _, e := range table {
		r.HandleFunc(e.Path, e.Handler)
	}
}
'''


def test_handlers_held_in_struct_fields_and_route_tables_are_joined_to_routes(tmp_path: Path) -> None:
    from app.codeguard import api_security
    _write(tmp_path, "app.go", STRUCT_ROUTES)
    eps, _ = api_security.analyze(build_inventory(tmp_path).files)
    got = {(e.method, e.path): e.handler for e in eps}
    assert got[("GET", "/admin")].startswith("adminHandler (app.go:")
    assert got[("GET", "/open")].startswith("Open (closure at app.go:")
    assert got[("GET", "/t/status")].startswith("adminHandler")
    assert got[("POST", "/t/update")].startswith("adminHandler")
    assert not [e for e in eps if "not found" in " ".join(e.notes)]

