from app.codeguard.intel import depuse
from app.codeguard.model import SourceFile


def sf(path: str, text: str, lang: str = "python") -> SourceFile:
    return SourceFile(path, lang, text, len(text))


def mods(index: depuse.ImportIndex) -> set[str]:
    return set(index.by_module)


def test_python_import_forms() -> None:
    text = (
        "import yaml\nimport os.path\nfrom yaml import safe_load\nfrom . import x\n"
        "from .y import z\nimport a, b as c\n\ndef f():\n    import lazy\n"
        "try:\n    import ujson\nexcept ImportError:\n    ujson = None\n"
    )
    idx = depuse.index_imports([sf("app/m.py", text)])
    assert mods(idx) >= {"yaml", "os", "a", "b", "lazy", "ujson"}
    assert "" not in idx.by_module and "x" not in idx.by_module and "z" not in idx.by_module
    assert [u.line for u in idx.by_module["yaml"]] == [1, 3]
    assert idx.by_module["lazy"][0].line == 9 and idx.by_module["ujson"][0].line == 11


def test_python_dynamic_imports_are_flagged() -> None:
    t = "import importlib\nm = importlib.import_module(name)\nn = __import__(other)\n"
    assert depuse.index_imports([sf("d.py", t)]).dynamic_files == {"d.py"}
    ok = "import importlib\nm = importlib.import_module('yaml')\n"
    idx = depuse.index_imports([sf("e.py", ok)])
    assert idx.dynamic_files == set() and "yaml" in idx.by_module


def test_python_syntax_error_falls_back_to_regex() -> None:
    idx = depuse.index_imports([sf("bad.py", "import yaml\ndef (:\n  from requests import get\n")])
    assert mods(idx) >= {"yaml", "requests"}


def test_javascript_import_forms() -> None:
    text = (
        "import x from 'lodash';\nimport {a} from \"lodash/fp\";\nimport '@aws-sdk/client-s3';\n"
        "const m = require('express');\nconst s = require(\"@scope/pkg/sub\");\n"
        "async function f(){ await import('chalk'); }\nexport * from 'rxjs';\n"
        "import r from './local';\nimport q from '../up';\nimport fs from 'fs';\n"
        "import p from 'node:path';\n// import c from 'commented'\n/* require('blocked') */\n"
    )
    idx = depuse.index_imports([sf("src/a.js", text, "javascript")])
    assert mods(idx) == {"lodash", "@aws-sdk/client-s3", "express", "@scope/pkg", "chalk", "rxjs"}
    assert [u.line for u in idx.by_module["lodash"]] == [1, 2]


def test_javascript_dynamic_requires_are_flagged() -> None:
    for t in ("const m = require(name);", "const m = await import(x);", "require(`a${b}`)"):
        idx = depuse.index_imports([sf("d.ts", t, "typescript")])
        assert idx.dynamic_files == {"d.ts"}, t


def test_dev_flag() -> None:
    for p in ("tests/t.py", "test/t.py", "spec/s.py", "pkg/conftest.py", "scripts/x.py"):
        assert depuse.index_imports([sf(p, "import yaml\n")]).by_module["yaml"][0].dev, p
    for p in ("a/b.test.js", "a/b.spec.ts", "__tests__/a.js"):
        idx = depuse.index_imports([sf(p, "import x from 'lodash'", "javascript")])
        assert idx.by_module["lodash"][0].dev, p
    assert not depuse.index_imports([sf("app/m.py", "import yaml\n")]).by_module["yaml"][0].dev


def test_import_names_aliases_and_defaults() -> None:
    g = depuse.import_names("pypi", "PyYAML")
    assert g == depuse.NameGuess(("yaml",), True)
    assert depuse.import_names("pypi", "Pillow").names == ("PIL",)
    assert depuse.import_names("pypi", "scikit-learn").names == ("sklearn",)
    plain = depuse.import_names("pypi", "requests")
    assert plain == depuse.NameGuess(("requests",), False)
    assert depuse.import_names("pypi", "my-lib").names == ("my_lib",)
    assert depuse.import_names("npm", "@scope/pkg") == depuse.NameGuess(("@scope/pkg",), True)
    assert depuse.import_names("npm", "lodash.merge").certain
    assert depuse.import_names("maven", "x") is None
    assert len(depuse.PYTHON_ALIASES) >= 50


def test_oversized_file_is_scanned_partially() -> None:
    text = "import yaml\n" + "x = 1\n" * 400_000 + "import late\n"
    idx = depuse.index_imports([sf("big.py", text)])
    assert "yaml" in idx.by_module and "late" not in idx.by_module
