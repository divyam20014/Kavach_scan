import json
from pathlib import Path

from app.advisory.store import AdvisoryStore
from app.codeguard import engine
from app.codeguard.intel import depuse
from app.codeguard.model import SourceFile
from tests.advisory_helpers import advisory, make_snapshot, pkg, trust, zip_dir


def sf(path: str, text: str, lang: str = "python") -> SourceFile:
    return SourceFile(path, lang, text, len(text))


def idx(*files: SourceFile) -> depuse.ImportIndex:
    return depuse.index_imports(list(files))


def cls(package, eco, source, index, manifests=None):  # type: ignore[no-untyped-def]
    return depuse.classify(package, eco, source, index, manifests or {})


REQ = {"requirements.txt": "PyYAML==5.0\nrequests==2.0\nPillow==9.0\nweird-lib==1.0\n"}


def test_imported_prefers_non_dev_evidence() -> None:
    i = idx(sf("tests/t.py", "import yaml\n"), sf("app.py", "import yaml\n"))
    r = cls("PyYAML", "pypi", "requirements.txt", i, REQ)
    assert r.state == "imported" and [(u.path, u.line) for u in r.evidence] == [("app.py", 1)]


def test_declared_never_imported_is_not_imported_in_scope() -> None:
    r = cls("requests", "pypi", "requirements.txt", idx(sf("a.py", "import os\n")), REQ)
    assert r.state == "unknown"  # plain python name is only a guess
    cert = {"requirements.txt": "PyYAML==5.0\n"}
    assert cls(
        "PyYAML", "pypi", "requirements.txt", idx(sf("a.py", "import os\n")), cert
    ).state == ("not_imported_in_scope")
    pk = {"package.json": json.dumps({"dependencies": {"left-pad": "1.0.0"}})}
    assert cls("left-pad", "npm", "package.json", idx(), pk).state == "not_imported_in_scope"


def test_alias_names_count_as_imports() -> None:
    i = idx(sf("a.py", "from PIL import Image\n"))
    assert cls("Pillow", "pypi", "requirements.txt", i, REQ).state == "imported"
    js = idx(sf("a.js", "const m = require('lodash/merge')\n", "javascript"))
    pk = {"package.json": json.dumps({"dependencies": {"lodash": "4.0.0"}})}
    assert cls("lodash", "npm", "package.json", js, pk).state == "imported"


def test_lockfile_only_package_is_transitive() -> None:
    pk = {"package.json": json.dumps({"dependencies": {"express": "4"}}), "package-lock.json": "{}"}
    assert cls("qs", "npm", "package-lock.json", idx(), pk).state == "transitive"
    assert cls("express", "npm", "package-lock.json", idx(), pk).state == "not_imported_in_scope"
    assert cls("qs", "npm", "package-lock.json", idx(), {}).state == "transitive"


def test_dev_dependency_used_only_in_tests_is_dev_only() -> None:
    pk = {"package.json": json.dumps({"devDependencies": {"jest": "1"}})}
    i = idx(sf("tests/a.test.js", "require('jest')", "javascript"))
    assert cls("jest", "npm", "package.json", i, pk).state == "dev_only"
    i2 = idx(sf("src/a.js", "require('jest')", "javascript"))
    assert cls("jest", "npm", "package.json", i2, pk).state == "imported"
    req = {"requirements-dev.txt": "pytest==7\n"}
    assert cls("pytest", "pypi", "requirements-dev.txt", idx(), req).state == "dev_only"
    pyp = {"pyproject.toml": '[tool.poetry.group.dev.dependencies]\nblack = "1"\n'}
    assert cls("black", "pypi", "pyproject.toml", idx(), pyp).state == "dev_only"


def test_dynamic_import_downgrades_to_unknown() -> None:
    i = idx(sf("a.js", "const m = require(name)", "javascript"))
    pk = {"package.json": json.dumps({"dependencies": {"left-pad": "1"}})}
    assert cls("left-pad", "npm", "package.json", i, pk).state == "unknown"
    assert cls("left-pad", "npm", "package.json", idx(sf("b.js", "x", "javascript")), pk).state == (
        "not_imported_in_scope"
    )


def test_unsupported_ecosystem_bundled_copy_and_broken_manifest_are_unknown() -> None:
    assert cls("log4j", "Maven", "pom.xml", idx()).state == "unknown"
    assert cls("jquery", "npm", "static/jquery.min.js", idx()).state == "unknown"
    bad = {"package.json": "{not json", "package-lock.json": "{}"}
    assert cls("qs", "npm", "package-lock.json", idx(), bad).state == "unknown"


def test_scoped_and_variable_require_never_wrongly_not_imported() -> None:
    pk = {"package.json": json.dumps({"dependencies": {"@scope/pkg": "1"}})}
    i = idx(sf("a.js", "require('@scope/pkg/sub')", "javascript"))
    assert cls("@scope/pkg", "npm", "package.json", i, pk).state == "imported"


# end to end -----------------------------------------------------------------------------------
def _scan(tmp_path: Path, files: dict[str, str], advisories):  # type: ignore[no-untyped-def]
    repo = tmp_path / "repo"
    for rel, text in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    snap, public = make_snapshot(tmp_path / "snap", advisories)
    keys = trust(tmp_path / "data" / "advisory" / "trusted_keys.txt", public)
    store = AdvisoryStore(tmp_path / "data")
    store.install(zip_dir(snap, tmp_path / "snap.zip"), keys)
    return engine.run_scan(repo, ["dependencies"], advisories=store, triage=False)


def _by_pkg(res):  # type: ignore[no-untyped-def]
    return {f.extra["package"].lower(): f for f in res.findings if f.engine == "dependencies"}


def test_end_to_end_states_and_severity_untouched(tmp_path: Path) -> None:
    advs = [
        advisory("GHSA-1", pkg("PyPI", "pyyaml", "4.0", "6.0")),
        advisory("GHSA-2", pkg("PyPI", "pillow", "8.0", "10.0")),
        advisory("GHSA-3", pkg("npm", "jest", "25.0", "29.0")),
        advisory("GHSA-4", pkg("npm", "qs", "6.0.0", "6.9.0")),
    ]
    files = {
        "requirements.txt": "PyYAML==5.0\nPillow==9.0\n",
        "package.json": '{"devDependencies": {"jest": "26.0.0"}}',
        "package-lock.json": json.dumps(
            {
                "lockfileVersion": 2,
                "packages": {
                    "": {},
                    "node_modules/jest": {"version": "26.0.0"},
                    "node_modules/qs": {"version": "6.5.0"},
                },
            }
        ),
        "app.py": "import yaml\n",
        "tests/a.test.js": "require('jest')\n",
    }
    res = _scan(tmp_path, files, advs)
    got = _by_pkg(res)
    assert got["pyyaml"].extra["dep_use"] == "imported"
    assert got["pyyaml"].extra["dep_use_evidence"] == "app.py:1"
    assert got["pillow"].extra["dep_use"] == "not_imported_in_scope"
    assert got["jest"].extra["dep_use"] == "dev_only"
    assert got["qs"].extra["dep_use"] == "transitive"
    assert all(f.severity == "high" for f in got.values())
    warn = [w for e in res.statuses for w in e.warnings if w.startswith("dependency use:")]
    assert warn == [
        "dependency use: 1 imported, 1 not imported, 1 transitive, 1 dev only, 0 unknown"
    ]
