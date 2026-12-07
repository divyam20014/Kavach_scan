"""Catalog 2026.12.2 additions, and the shared-parse optimisation of the Python call matcher."""

from __future__ import annotations

import re
import time
from pathlib import Path

import pytest

from app.codeguard import engine
from app.codeguard.inventory import build_inventory
from app.codeguard.rules import (
    CATALOG_VERSION,
    REDOS_SHAPE,
    RULES,
    run_lab,
    run_rules,
    scan_snippet,
)
from app.codeguard.rules_more import MORE_RULES


def test_catalog_reaches_one_hundred_unique_rules() -> None:
    ids = [r.id for r in RULES]
    assert len(ids) == len(set(ids)) and len(ids) >= 100
    assert {r.id for r in MORE_RULES} <= set(ids) and len(MORE_RULES) >= 30
    assert CATALOG_VERSION == "2026.12.2"


def test_every_rule_in_the_catalog_passes_its_fixtures() -> None:
    results = run_lab(MORE_RULES)
    assert [(r.rule_id, r.failures) for r in results if not r.passed] == []
    assert all(r.fixtures >= 2 for r in results)
    assert [r.rule_id for r in run_lab() if not r.passed] == []


def test_new_rules_are_mapped_and_never_claim_confirmed() -> None:
    for r in MORE_RULES:
        assert r.cwe and r.owasp and r.remediation, r.id
        assert r.confidence in ("probable", "potential", "needs_review"), r.id
        if r.unless_file and not r.require_file:
            assert r.confidence == "needs_review", r.id  # infers a control is missing


def test_new_patterns_are_not_redos_shaped_and_stay_fast_on_hostile_lines() -> None:
    hostile = [
        "a" * 5000,
        "assert " + "(" * 400,
        "postgres://" + "a:" * 1500,
        "ports: - " + "1" * 2000,
        '"' + "x" * 2000 + '": "*',
        "localStorage.setItem(" + "'" * 800,
        "_.merge(" + "req.body, " * 300,
    ]
    for r in MORE_RULES:
        for pat in (r.pattern, r.unless, r.require_file, r.unless_file, r.files, r.call):
            if not pat:
                continue
            assert not REDOS_SHAPE.search(pat), (r.id, pat)
            rx = re.compile(pat, re.M)
            started = time.perf_counter()
            for line in hostile:
                rx.search(line)
            assert time.perf_counter() - started < 1.0, (r.id, pat)


VULNERABLE = {
    "app/views.py": (
        "import requests\n"
        "from django.views.decorators.csrf import csrf_exempt\n"
        "@csrf_exempt\n"
        "def pay(request):\n"
        "    assert request.user.is_admin\n"
        "    return requests.get(request.GET['u'])\n"
    ),
    "app/settings.py": "SECRET_KEY = 'k3y-committed-to-git-1234567'\n",
    "web/server.js": "const app = express();\nlocalStorage.setItem('access_token', t);\n_.merge(cfg, req.body);\n",
    "docker-compose.yml": "services:\n  db:\n    image: postgres\n    ports:\n      - \"5432:5432\"\n",
    ".github/workflows/ci.yml": "jobs:\n  b:\n    steps:\n      - uses: acme/act@main\n",
    "k8s/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nspec:\n  hostNetwork: true\n",
    "package.json": '{\n  "dependencies": {\n    "left-pad": "*"\n  }\n}\n',
    "app/keys.py": "k = hashlib.pbkdf2_hmac('sha256', pw, salt, 1000)\n",
}
EXPECTED = {
    "CG-DOS-001", "CG-AUTH-015", "CG-AUTH-012", "CG-CFG-019", "CG-API-008", "CG-API-009", "CG-AUTH-013",
    "CG-INJ-003", "CG-CFG-023", "CG-CFG-025", "CG-CFG-024", "CG-DEP-001", "CG-CRYPTO-007",
}
FIXED = {
    "app/views.py": (
        "import requests\n"
        "def pay(request):\n"
        "    if not request.user.is_admin:\n"
        "        raise PermissionError\n"
        "    return requests.get(allowed_url(request), timeout=5)\n"
    ),
    "app/settings.py": "SECRET_KEY = os.environ['SECRET_KEY']\n",
    "web/server.js": "const app = express();\napp.use(helmet());\napp.use(rateLimit());\nconst b = schema.parse(req.body);\n",
    "docker-compose.yml": "services:\n  db:\n    image: postgres\n    ports:\n      - \"127.0.0.1:5432:5432\"\n",
    ".github/workflows/ci.yml": "jobs:\n  b:\n    steps:\n      - uses: acme/act@3b5ba2b8f2f0c5c0f6f0e0c8f3d1b7e2a4c9d1e0\n",
    "k8s/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nspec:\n  securityContext:\n    runAsNonRoot: true\n",
    "package.json": '{\n  "dependencies": {\n    "left-pad": "^1.3.0"\n  }\n}\n',
    "app/keys.py": "k = hashlib.pbkdf2_hmac('sha256', pw, salt, 600000)\n",
}


def _write(root: Path, tree: dict[str, str]) -> None:
    for rel, text in tree.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")


def test_a_realistic_tree_triggers_the_expected_rules_through_the_full_engine(tmp_path: Path) -> None:
    _write(tmp_path, VULNERABLE)
    result = engine.run_scan(tmp_path, list(engine.ALL_ENGINES), checkpoint=lambda: None)
    fired = {f.rule_id for f in result.findings}
    assert EXPECTED <= fired, EXPECTED - fired
    assert result.failed_engines == []
    assert all(f.confidence != "confirmed" for f in result.findings)


def test_the_fixed_twin_is_quiet(tmp_path: Path) -> None:
    _write(tmp_path, FIXED)
    findings, _ = run_rules(build_inventory(tmp_path).files, MORE_RULES)
    assert [(f.rule_id, f.path, f.line) for f in findings] == []


def test_shared_parse_gives_exactly_the_findings_of_per_rule_parsing(tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "a.py": "import requests, hashlib\nrequests.get(u)\nhashlib.md5(password.encode())\n"
            "requests.post(u, verify=False)\nresp.set_cookie('s', v)\n",
            "b.py": "import yaml\nyaml.load(x)\nthis is not python (\n",
            "c.py": "from requests import get\nget(u, timeout=1)\nget(u)\n",
        },
    )
    files = build_inventory(tmp_path).files
    py_rules = tuple(r for r in RULES if r.kind == "pycall")
    assert len(py_rules) >= 5
    shared, per_shared = run_rules(files, py_rules)
    separate = []
    per_separate: dict[str, int] = {}
    for r in py_rules:
        f, p = run_rules(files, (r,))
        separate += f
        per_separate.update(p)
    key = lambda f: (f.rule_id, f.path, f.line)  # noqa: E731
    assert sorted(map(key, shared)) == sorted(map(key, separate))
    assert per_shared == per_separate
    assert any(f.rule_id == "CG-DOS-001" for f in shared)  # the file with a syntax error is skipped, not fatal


def test_documentation_style_and_safe_idioms_do_not_trigger() -> None:
    assert scan_snippet("a.py", "DB = os.environ['DATABASE_URL']\n", MORE_RULES) == []
    assert scan_snippet("a.js", "localStorage.setItem('theme', 'dark');\n", MORE_RULES) == []
    assert scan_snippet("a.py", "assert total > 0\n", MORE_RULES) == []
    assert scan_snippet("tests/test_x.py", "assert request.user.is_admin\n", MORE_RULES) == []


@pytest.mark.parametrize("name", ["views.py", "app/views.py"])
def test_requests_with_a_timeout_are_not_flagged(name: str) -> None:
    assert scan_snippet(name, "import requests\nrequests.get(u, timeout=3)\n", MORE_RULES) == []
