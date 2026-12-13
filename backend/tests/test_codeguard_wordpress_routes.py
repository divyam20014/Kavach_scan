"""WordPress plugin entry points: ajax and admin-post hooks, REST routes, and files that are not URLs."""

from __future__ import annotations

from pathlib import Path

from app.codeguard.api_security import analyze as api_analyze
from app.codeguard.inventory import build_inventory

PLUGIN = """<?php
/* Plugin Name: Demo */
if (!defined('ABSPATH')) { exit; }

class Demo_Ajax {
    public function __construct() {
        add_action('wp_ajax_demo_save', array($this, 'save'));
        add_action('wp_ajax_nopriv_demo_lookup', [$this, 'lookup']);
        add_action('wp_ajax_demo_lookup', [$this, 'lookup']);
        add_action('admin_post_demo_export', 'demo_export');
        add_action('wp_ajax_demo_inline', function () { echo check_ajax_referer('x'); });
    }
    public function save() {
        check_ajax_referer('demo');
        if (!current_user_can('manage_options')) { wp_die(); }
        update_option('demo', $_POST['value']);
    }
    public function lookup() {
        global $wpdb;
        $id = $_GET['id'];
        echo $wpdb->get_var("SELECT name FROM t WHERE id = $id");
    }
}

function demo_export() { readfile($_GET['file']); }

add_action('rest_api_init', function () {
    register_rest_route('demo/v1', '/items/(?P<id>\\d+)', array(
        'methods' => 'POST',
        'callback' => 'demo_rest_item',
        'permission_callback' => '__return_true',
    ));
    register_rest_route('demo/v1', '/admin', [
        'methods' => WP_REST_Server::READABLE,
        'callback' => 'demo_rest_admin',
        'permission_callback' => function () { return current_user_can('manage_options'); },
    ]);
    register_rest_route('demo/v1', '/open', ['methods' => 'GET', 'callback' => 'demo_rest_open']);
});

function demo_rest_item($req) { return $req['id']; }
function demo_rest_admin($req) { return 1; }
function demo_rest_open($req) { return 1; }
"""


def _eps(tmp_path: Path, files: dict[str, str]):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    eps, _ = api_analyze(build_inventory(tmp_path).files)
    return {e.path: e for e in eps}


def test_ajax_admin_post_and_rest_routes_are_inventoried_with_their_access(tmp_path: Path) -> None:
    by = _eps(tmp_path, {"demo.php": PLUGIN})
    save = by["/wp-admin/admin-ajax.php?action=demo_save"]
    assert save.handler.endswith("Demo_Ajax@save") and save.auth == "required"
    assert by["/wp-admin/admin-ajax.php?action=demo_lookup"].auth == "public"  # a nopriv twin makes it public
    assert by["/wp-admin/admin-ajax.php?action=demo_lookup"].handler.endswith("Demo_Ajax@lookup")
    assert by["/wp-admin/admin-post.php?action=demo_export"].auth == "required"
    assert by["/wp-json/demo/v1/items/{id}"].method == "POST" and by["/wp-json/demo/v1/items/{id}"].auth == "public"
    assert by["/wp-json/demo/v1/admin"].auth == "required"
    assert by["/wp-json/demo/v1/open"].auth == "public"  # no permission_callback: WordPress serves it to everyone


def test_closure_callbacks_do_not_take_a_string_from_their_body_as_the_handler(tmp_path: Path) -> None:
    by = _eps(tmp_path, {"demo.php": PLUGIN})
    assert "x" not in by["/wp-admin/admin-ajax.php?action=demo_inline"].handler.split("@")[-1].split()


def test_class_files_and_direct_access_guarded_files_are_not_urls(tmp_path: Path) -> None:
    by = _eps(tmp_path, {
        "demo.php": PLUGIN,
        "lib/Model.php": "<?php\nclass Model {\n    function find() { return $_GET['id']; }\n}\n",
        "lib/guarded.php": "<?php\nif ( ! defined( 'ABSPATH' ) ) exit;\n$x = $_GET['a'];\necho $x;\n",
        "page.php": "<?php\n$x = $_GET['a'];\necho $x;\n",
    })
    assert "/page.php" in by
    assert "/lib/Model.php" not in by and "/lib/guarded.php" not in by and "/demo.php" not in by


def test_closure_callbacks_still_give_the_route_its_access_evidence(tmp_path: Path) -> None:
    by = _eps(tmp_path, {"demo.php": (
        "<?php\nif (!defined('ABSPATH')) { exit; }\n"
        "add_action('wp_ajax_demo_admin', function () {\n    if (!current_user_can('manage_options')) { wp_die(); }\n    update_option('x', $_POST['v']);\n});\n"
        "add_action('wp_ajax_nopriv_demo_open', function () {\n    echo $_GET['q'];\n});\n"
        "register_rest_route('demo/v1', '/c', ['methods' => 'GET', 'callback' => function ($r) {\n    if (!current_user_can('read')) { return 0; }\n    return 1;\n}]);\n")})
    admin = by["/wp-admin/admin-ajax.php?action=demo_admin"]
    assert admin.auth == "required" and "current_user_can" in admin.auth_evidence
    assert by["/wp-admin/admin-ajax.php?action=demo_open"].auth == "public"
    assert by["/wp-json/demo/v1/c"].auth == "required"


def test_php_query_with_an_interpolated_double_quoted_string_is_injectable(tmp_path: Path) -> None:
    from app.codeguard.taint_lexical import analyze
    (tmp_path / "a.php").write_text(
        "<?php\nfunction h() {\n  global $wpdb;\n  $q = $_POST['q'];\n  $wpdb->query(\"SELECT * FROM t WHERE n = '$q'\");\n"
        "  $wpdb->query('SELECT * FROM t WHERE n = ?');\n  $wpdb->query(\"SELECT 1\");\n}\n", encoding="utf-8")
    assert [(f.line, f.extra["vuln_class"]) for f in analyze(build_inventory(tmp_path).files)] == [(5, "sql_injection")]
