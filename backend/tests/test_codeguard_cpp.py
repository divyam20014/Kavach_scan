"""C and C++ support in the lexical taint engine (capped at 'potential')."""

from __future__ import annotations

from pathlib import Path

from app.codeguard import engine
from app.codeguard.inventory import build_inventory
from app.codeguard.taint_lexical import analyze

VULN_C = """#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    char cmd[256];
    char line[128];
    snprintf(cmd, sizeof cmd, "ls %s", argv[1]);
    system(cmd);
    fgets(line, sizeof line, stdin);
    FILE *f = fopen(line, "r");
    char *home = getenv("HOME");
    char query[512];
    sprintf(query, "SELECT * FROM t WHERE n = '%s'", line);
    sqlite3_exec(db, query, 0, 0, 0);
    void *h = dlopen(argv[2], RTLD_NOW);
    return 0;
}
"""

SAFE_C = """int main(int argc, char **argv) {
    int n = atoi(argv[1]);
    char cmd[64];
    snprintf(cmd, sizeof cmd, "head -n %d log.txt", n);
    system(cmd);
    char *name = basename(argv[2]);
    FILE *f = fopen(name, "r");
    system("ls /tmp");
    // system(argv[1]);
    return 0;
}
"""

CPP = """#include <iostream>
#include <fstream>

int run() {
    std::string path;
    std::getline(std::cin, path);
    std::ifstream in(path);
    std::string host;
    std::cin >> host;
    struct hostent *h = gethostbyname(host.c_str());
    return 0;
}
"""


def _write(root: Path, name: str, text: str) -> None:
    (root / name).write_text(text, encoding="utf-8")


def test_c_and_cpp_files_are_inventoried_and_no_longer_unsupported(tmp_path: Path) -> None:
    _write(tmp_path, "a.c", VULN_C)
    _write(tmp_path, "b.cpp", CPP)
    _write(tmp_path, "c.hpp", "int x;\n")
    _write(tmp_path, "x.m", "print(1)\n")
    cov = build_inventory(tmp_path).coverage()
    assert {"c", "c++"} <= set(cov["languages"])
    assert cov["unsupported_source_files"] == {"objective-c": 1}


def test_c_input_buffers_and_string_building_reach_sinks(tmp_path: Path) -> None:
    _write(tmp_path, "a.c", VULN_C)
    findings = analyze(build_inventory(tmp_path).files)
    by_class = {f.extra["vuln_class"]: f.line for f in findings}
    assert {"command_injection", "path_traversal", "sql_injection", "code_injection"} <= set(by_class)
    assert by_class["command_injection"] == 8 and by_class["path_traversal"] == 10
    assert by_class["sql_injection"] == 14
    assert all(f.confidence == "potential" and f.extra["analysis"] == "lexical" for f in findings)


def test_c_numeric_conversion_basename_literals_and_comments_are_quiet(tmp_path: Path) -> None:
    _write(tmp_path, "a.c", SAFE_C)
    assert [(f.extra["vuln_class"], f.line) for f in analyze(build_inventory(tmp_path).files)] == []


def test_cpp_cin_getline_and_stream_sinks(tmp_path: Path) -> None:
    _write(tmp_path, "b.cpp", CPP)
    classes = {f.extra["vuln_class"] for f in analyze(build_inventory(tmp_path).files)}
    assert {"path_traversal", "ssrf"} <= classes


def test_c_taint_does_not_leak_between_functions(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "a.c",
        "void one(void) {\n    char buf[10];\n    fgets(buf, 10, stdin);\n}\n"
        "void two(void) {\n    system(buf);\n}\n",
    )
    assert analyze(build_inventory(tmp_path).files) == []


def test_c_runs_through_the_full_engine_without_failed_engines(tmp_path: Path) -> None:
    _write(tmp_path, "a.c", VULN_C)
    res = engine.run_scan(tmp_path, list(engine.ALL_ENGINES), checkpoint=lambda: None)
    assert res.failed_engines == []
    assert any(f.path == "a.c" and f.extra.get("vuln_class") == "command_injection" for f in res.findings)
