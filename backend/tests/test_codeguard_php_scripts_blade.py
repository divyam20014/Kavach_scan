"""Script-per-URL PHP routes (pages, includes, self-guards) and Blade taint (controller variables, stored attributes)."""

from __future__ import annotations

from pathlib import Path

from app.codeguard import engine
from app.codeguard.api_security import analyze as api_analyze
from app.codeguard.inventory import build_inventory
from app.codeguard.taint_lexical import analyze


def _write(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


SITE = {
    "login.php": "<?php\nsession_start();\nif ($_POST['user'] == 'a') { $_SESSION['uid'] = 1; header('Location: /'); }\n",
    "account.php": "<?php\nsession_start();\nif (!isset($_SESSION['uid'])) { header('Location: login.php'); exit; }\n$id = $_GET['id'];\n"
                   "$r = mysqli_query($db, \"SELECT * FROM users WHERE id = $id\");\n",
    "export.php": "<?php\n$table = $_GET['table'];\n$r = mysqli_query($db, \"SELECT * FROM $table\");\n",
    "page/index.php": "<?php\nrequire_once '../inc/guard.php';\n$mode = $_GET['mode'];\ninclude \"modes/{$mode}.php\";\n",
    "page/modes/low.php": "<?php\n$q = $_GET['q'];\nmysqli_query($db, \"SELECT * FROM t WHERE n = '$q'\");\n",
    "inc/guard.php": "<?php\nsession_start();\nif (empty($_SESSION['uid'])) { die('login first'); }\n",
    "lib/helpers.php": "<?php\nfunction clean($s) { return trim($s); }\n",
}


def test_every_page_that_reads_the_request_is_a_route_and_includes_belong_to_their_page(tmp_path: Path) -> None:
    _write(tmp_path, SITE)
    eps, findings = api_analyze(build_inventory(tmp_path).files)
    by = {e.path: e for e in eps}
    assert {"/login.php", "/account.php", "/export.php", "/page/index.php"} <= set(by)
    assert "/page/modes/low.php" not in by and "/lib/helpers.php" not in by and "/inc/guard.php" not in by
    assert by["/account.php"].auth == "required" and by["/page/index.php"].auth == "required"
    assert by["/export.php"].auth == "none-detected" and by["/login.php"].auth == "public"
    assert by["/page/index.php"].includes == ("page/modes/low.php", "inc/guard.php") or set(by["/page/index.php"].includes) >= {"page/modes/low.php"}
    assert "q" in by["/page/index.php"].params and "mode" in by["/page/index.php"].params
    assert [f.path for f in findings if f.rule_id == "CG-AUTHN-001"] == ["export.php"]


def test_script_routes_are_entry_points_in_the_call_graph(tmp_path: Path) -> None:
    _write(tmp_path, SITE)
    res = engine.run_scan(tmp_path, ["injection", "api_security", "authentication"], sbom=False, git_log=lambda: None)
    assert res.intel is not None
    cg = res.intel.summary["call_graph"]
    assert cg["entry_points"] >= 4 and cg["routes_without_handler"] == 0
    states = {(f.path, f.line): r.state for f in res.findings for r in res.intel.reach if r.fingerprint == f.fingerprint
              if f.rule_id == "CG-LX-SQLI"}
    assert states[("export.php", 3)] == "confirmed_reachable"           # the script is the URL
    assert states[("page/modes/low.php", 3)] == "potentially_reachable"  # included: may be conditional


CONTROLLER = ("<?php\nclass NoteController {\n  public function show(Request $request) {\n    $q = $request->input('q');\n    $safe = 'static';\n"
              "    return view('notes.show', ['query' => $q, 'title' => $safe]);\n  }\n"
              "  public function store(Request $request) {\n    Note::create($request->only(['title', 'body']));\n  }\n}\n")
VIEW = ("<h1>{!! $title !!}</h1>\n<p>{!! $query !!}</p>\n<p>{{ $query }}</p>\n<a onclick=\"go('{{ $query }}')\">x</a>\n"
        "<p>{!! e($query) !!}</p>\n<ul>@foreach ($notes as $n)<li>{!! $n->body !!}</li><li>{{ $n->title }}</li>@endforeach</ul>\n"
        "<p>{!! request('x') !!}</p>\n")


def test_blade_raw_output_of_controller_variables_stored_attributes_and_the_request(tmp_path: Path) -> None:
    _write(tmp_path, {"app/Http/Controllers/NoteController.php": CONTROLLER, "resources/views/notes/show.blade.php": VIEW})
    got = {(f.line, f.extra["source_kind"]) for f in analyze(build_inventory(tmp_path).files)
           if f.path.endswith("show.blade.php") and f.extra["vuln_class"] == "xss"}
    assert (2, "http") in got        # {!! $query !!}: the controller's $q came from the request
    assert (4, "http") in got        # {{ $query }} inside onclick: escaping does not stop a handler
    assert (6, "stored") in got      # {!! $n->body !!}: `body` is filled from the request in store()
    assert (7, "http") in got        # {!! request('x') !!}
    assert {ln for ln, _ in got}.isdisjoint({1, 3, 5})  # a constant, plain escaping and e() are quiet
