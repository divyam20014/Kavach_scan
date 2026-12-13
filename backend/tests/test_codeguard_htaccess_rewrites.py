"""Apache RewriteRule: a pretty URL that maps onto a PHP script is a route to that script."""

from __future__ import annotations

from pathlib import Path

from app.codeguard.api_security import analyze as api_analyze
from app.codeguard.inventory import build_inventory

HTACCESS = """RewriteEngine On
RewriteBase /
RewriteCond %{REQUEST_FILENAME} !-f
RewriteRule ^user/([0-9]+)/?$ profile.php?uid=$1 [L,QSA]
RewriteRule ^search/(.*)$ /find.php?q=$1 [L]
RewriteRule ^old-page$ new.php [R=301,L]
RewriteRule ^(.*)$ $1.php
RewriteRule ^ index.php [L]
RewriteRule ^secret$ forbidden.php [F]
"""

PROFILE = "<?php\nsession_start();\nif (!isset($_SESSION['uid'])) { header('Location: login.php'); exit; }\n$id = $_GET['uid'];\nmysqli_query($c, \"SELECT * FROM users WHERE id=$id\");\n"
FIND = "<?php\necho $_GET['q'];\n"


def _routes(tmp_path: Path, files: dict[str, str]):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    eps, _ = api_analyze(build_inventory(tmp_path).files)
    return eps


def test_rewrite_rules_become_routes(tmp_path: Path) -> None:
    eps = _routes(tmp_path, {"site/.htaccess": HTACCESS, "site/profile.php": PROFILE, "site/find.php": FIND,
                             "site/new.php": FIND, "site/index.php": "<?php echo 'hi';\n", "site/forbidden.php": FIND})
    pretty = {e.path: e for e in eps if ".htaccess" in e.file}
    assert set(pretty) == {"/site/user/{p1}", "/site/search/{p1}"}
    prof = pretty["/site/user/{p1}"]
    assert "uid" in prof.params and prof.handler == "site/profile.php"
    assert prof.auth_evidence
    assert "q" in pretty["/site/search/{p1}"].params


def test_no_htaccess_means_no_extra_routes(tmp_path: Path) -> None:
    eps = _routes(tmp_path, {"site/profile.php": PROFILE})
    assert [e.path for e in eps] == ["/site/profile.php"]
