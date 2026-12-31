from app.ruleengine import project, summary


def S(qual: str, path: str) -> summary.Summary:
    return summary.Summary(qual, path, ("x",), {0: ((1, "param", "x"),)}, None, frozenset())


def table(files: dict[str, tuple[list[str], dict[str, str]]]) -> project.SummaryTable:
    t = project.SummaryTable()
    for path, (quals, imports) in files.items():
        t.add(path, [S(q, path) for q in quals], imports)
    return t


def imps(code: str, lang: str = "python") -> dict[str, str]:
    return project.file_imports(lang, code)


def test_python_import_bindings() -> None:
    got = imps(
        "from helpers import run\nimport helpers as h\nfrom pkg.sub import run as go\n"
        "from .rel import thing\nimport plain\nimport a.b\nfrom . import sib\n"
    )
    assert got["run"] == "helpers:run" and got["h"] == "helpers:"
    assert got["go"] == "pkg.sub:run" and got["thing"] == ".rel:thing"
    assert got["plain"] == "plain:" and got["a.b"] == "a.b:" and got["sib"] == ".:sib"


def test_javascript_import_bindings() -> None:
    got = imps(
        "import { run, x as y } from './helpers';\nimport * as h from '../lib/h';\n"
        "import d from './d';\nconst { go, z: w } = require('./helpers.js');\n"
        "const m = require('./m');\nconst f = require('./q').f;\n",
        "javascript",
    )
    assert got["run"] == "./helpers:run" and got["y"] == "./helpers:x"
    assert got["h"] == "../lib/h:" and got["d"] == "./d:default"
    assert got["go"] == "./helpers.js:go" and got["w"] == "./helpers.js:z"
    assert got["m"] == "./m:" and got["f"] == "./q:f"


def test_python_from_import_and_alias_call() -> None:
    t = table(
        {"app.py": ([], {"run": "helpers:run", "h": "helpers:"}), "helpers.py": (["run"], {})}
    )
    assert t.resolve("app.py", "run", "").path == "helpers.py"
    assert t.resolve("app.py", "run", "h").path == "helpers.py"
    assert t.resolve("app.py", "other", "h") is None


def test_python_aliased_function_and_dotted_package() -> None:
    t = table({"app.py": ([], {"go": "pkg.sub:run"}), "pkg/sub.py": (["run"], {})})
    assert t.resolve("app.py", "go", "").path == "pkg/sub.py"
    t2 = table({"app.py": ([], {"go": "pkg.sub:run"}), "pkg/sub/__init__.py": (["run"], {})})
    assert t2.resolve("app.py", "go", "").path == "pkg/sub/__init__.py"


def test_package_reexport_is_not_followed() -> None:
    t = table(
        {"app.py": ([], {"run": "pkg:run"}), "pkg/__init__.py": ([], {"run": "pkg.impl:run"}),
         "pkg/impl.py": (["run"], {})}
    )  # fmt: skip
    assert t.resolve("app.py", "run", "") is None


def test_relative_imports_resolve_against_the_importing_directory() -> None:
    t = table({"pkg/a.py": ([], {"run": ".helpers:run"}), "pkg/helpers.py": (["run"], {}),
               "helpers.py": (["run"], {})})  # fmt: skip
    assert t.resolve("pkg/a.py", "run", "").path == "pkg/helpers.py"
    up = table({"pkg/a.py": ([], {"run": "..top:run"}), "top.py": (["run"], {})})
    assert up.resolve("pkg/a.py", "run", "").path == "top.py"
    sib = table({"pkg/a.py": ([], {"helpers": ".:helpers"}), "pkg/helpers.py": (["run"], {})})
    assert sib.resolve("pkg/a.py", "run", "helpers").path == "pkg/helpers.py"


def test_javascript_resolution_probes_extensions_and_index() -> None:
    t = table(
        {"src/app.js": ([], {"run": "./helpers:run", "h": "../lib/h:", "go": "./util.js:go"}),
         "src/helpers.ts": (["run"], {}), "lib/h/index.js": (["run"], {}), "src/util.js": (["go"], {})}
    )  # fmt: skip
    assert t.resolve("src/app.js", "run", "").path == "src/helpers.ts"
    assert t.resolve("src/app.js", "run", "h").path == "lib/h/index.js"
    assert t.resolve("src/app.js", "go", "").path == "src/util.js"


def test_same_file_function_wins_and_duplicates_are_ambiguous() -> None:
    t = table({"a.py": (["run"], {"run": "b:run"}), "b.py": (["run"], {})})
    assert t.resolve("a.py", "run", "").path == "a.py"
    dup = table({"a.py": ([], {"run": "b:run"}), "b.py": (["run", "run"], {})})
    assert dup.resolve("a.py", "run", "") is None
    local_dup = table({"a.py": (["run", "run"], {"run": "b:run"}), "b.py": (["run"], {})})
    assert local_dup.resolve("a.py", "run", "") is None


def test_no_import_means_no_resolution_across_files() -> None:
    t = table({"a.py": ([], {}), "b.py": (["run"], {}), "c.py": (["run"], {})})
    assert t.resolve("a.py", "run", "") is None
    t2 = table({"a.py": ([], {}), "b.py": (["run"], {})})
    assert t2.resolve("a.py", "run", "") is None


def test_import_of_a_file_outside_the_scan_is_unresolved() -> None:
    t = table({"a.py": ([], {"run": "missing:run"}), "b.js": ([], {"x": "./nope:x"})})
    assert t.resolve("a.py", "run", "") is None and t.resolve("b.js", "x", "") is None


def test_windows_separators_are_normalised() -> None:
    t = table({"src\\app.js": ([], {"run": "./helpers:run"}), "src\\helpers.js": (["run"], {})})
    assert t.resolve("src/app.js", "run", "").path.replace("\\", "/") == "src/helpers.js"


def test_view_exposes_local_imported_and_module_alias_names() -> None:
    t = table(
        {
            "app.py": (["local"], {"run": "helpers:run", "h": "helpers:"}),
            "helpers.py": (["run", "Cls.m"], {}),
        }  # fmt: skip
    )
    v = t.view("app.py")
    assert set(v) == {"local", "run", "h.run"}
