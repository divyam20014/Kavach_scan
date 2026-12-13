"""Use-after-free and double free in C/C++, and the other memory-safety sinks of the lexical engine."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.codeguard import memsafety
from app.codeguard.inventory import build_inventory
from app.codeguard.model import SourceFile
from app.codeguard.taint_lexical import analyze


def _mem(code: str, lang: str = "c") -> list[tuple[str, int]]:
    return sorted((f.rule_id, f.line) for f in memsafety.analyze([SourceFile("a.c", lang, code, len(code))]))


def test_use_after_free_and_double_free() -> None:
    code = ("void f(struct node *p) {\n  free(p);\n  p->next = 0;\n}\n"
            "void g(char *buf) {\n  free(buf);\n  puts(\"x\");\n  free(buf);\n}\n"
            "void h(char *s) {\n  free(s);\n  log_line(s);\n}\n")
    assert _mem(code) == [("CG-MEM-001", 3), ("CG-MEM-001", 12), ("CG-MEM-002", 8)]


def test_reassignment_null_and_leaving_branches_are_safe() -> None:
    code = ("void a(char *p) {\n  free(p);\n  p = NULL;\n  if (p) p[0] = 1;\n}\n"
            "void b(char *p) {\n  if (bad) {\n    free(p);\n    return;\n  }\n  p[0] = 1;\n}\n"
            "void c(char *p) {\n  free(p);\n  p = malloc(8);\n  p[0] = 1;\n}\n"
            "void d(char *p) {\n  free(p);\n  if (p == NULL) return;\n}\n"
            "void e(char *p, char *q) {\n  free(p);\n  q->x = 1;\n}\n")
    assert _mem(code) == []


def test_cpp_delete_and_delete_array() -> None:
    code = "void f(Item *it, int *arr) {\n  delete it;\n  it->run();\n  delete[] arr;\n  arr[0] = 1;\n}\n"
    assert _mem(code, "c++") == [("CG-MEM-001", 3), ("CG-MEM-001", 5)]


def _classes(tmp_path: Path, name: str, code: str) -> dict[str, list[int]]:
    (tmp_path / name).write_text(code, encoding="utf-8")
    out: dict[str, list[int]] = {}
    for f in analyze(build_inventory(tmp_path).files):
        out.setdefault(f.extra["vuln_class"], []).append(f.line)
    return out


HANDLER = "void handle(const HttpRequest& req) {\n%s}\n"


@pytest.mark.parametrize(("body", "cls", "line"), [
    ('  fprintf(log, req.header("X-Forwarded-For").c_str());\n', "format_string", 2),
    ('  syslog(LOG_INFO, req.query.c_str());\n', "format_string", 2),
    ('  size_t n = atoi(req.header("Content-Length").c_str());\n  size_t total = n * sizeof(Item);\n  Item *p = (Item *)malloc(total);\n', "integer_overflow", 4),
    ('  int i = atoi(req.query.c_str());\n  table[i] = 1;\n', "out_of_bounds", 3),
    ('  size_t n = strtoul(req.header("X-Len").c_str(), 0, 10);\n  recv(fd, buf, n, 0);\n', "out_of_bounds", 3),
], ids=["fprintf", "syslog", "alloc-product", "index", "recv-length"])
def test_c_memory_sinks_are_reported(tmp_path: Path, body: str, cls: str, line: int) -> None:
    assert _classes(tmp_path, "a.cpp", HANDLER % body).get(cls) == [line]


@pytest.mark.parametrize("body", [
    '  fprintf(log, "%s", req.header("X-Forwarded-For").c_str());\n',
    '  size_t n = atoi(req.header("Content-Length").c_str());\n  if (n > 1000) return;\n  char *p = (char *)malloc(n * 4);\n',
    '  int i = atoi(req.query.c_str());\n  if (i >= 8) return;\n  table[i] = 1;\n',
    '  std::string key = req.query;\n  headers[key] = "x";\n',
    '  recv(fd, buf, sizeof(buf), 0);\n',
], ids=["literal-format", "checked-alloc", "checked-index", "map-key", "sizeof-length"])
def test_c_memory_sinks_stay_quiet_when_bounded(tmp_path: Path, body: str) -> None:
    got = _classes(tmp_path, "a.cpp", HANDLER % body)
    assert not {"format_string", "integer_overflow", "out_of_bounds"} & set(got)


def test_a_function_that_frees_its_parameter_makes_the_caller_use_after_free() -> None:
    code = ("void destroy(struct node *n) {\n  free(n->name);\n  free(n);\n}\n"
            "void run(struct node *a, struct node *b) {\n  destroy(a);\n  a->count = 0;\n  destroy(b);\n  b = NULL;\n}\n"
            "void twice(struct node *c) {\n  destroy(c);\n  free(c);\n}\n")
    assert _mem(code) == [("CG-MEM-001", 7), ("CG-MEM-002", 13)]


def test_a_function_that_frees_only_on_one_branch_is_not_a_releaser() -> None:
    code = ("void maybe(char *p, int drop) {\n  if (drop) {\n    free(p);\n  }\n}\n"
            "void run(char *q) {\n  maybe(q, 0);\n  q[0] = 1;\n}\n")
    assert _mem(code) == []


def test_archive_entry_name_written_into_a_path_is_zip_slip(tmp_path: Path) -> None:
    code = ("void extract(mz_zip_archive *zip, int n, const char *dir) {\n  for (int i = 0; i < n; i++) {\n    char name[256];\n"
            "    mz_zip_reader_get_filename(zip, i, name, sizeof(name));\n    char out[512];\n    snprintf(out, sizeof(out), \"%s/%s\", dir, name);\n"
            "    FILE *f = fopen(out, \"wb\");\n  }\n}\n")
    (tmp_path / "z.c").write_text(code, encoding="utf-8")
    assert "path_traversal" in {f.extra["vuln_class"] for f in analyze(build_inventory(tmp_path).files)}
