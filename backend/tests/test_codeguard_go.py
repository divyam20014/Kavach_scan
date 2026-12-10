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
    _write(tmp_path, "x.m", "fn main() {}\n")
    inv = build_inventory(tmp_path)
    cov = inv.coverage()
    assert "go" in cov["languages"]
    assert cov["unsupported_source_files"] == {"objective-c": 1}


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
