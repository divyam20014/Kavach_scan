"""Objective-C support in the lexical taint engine (capped at 'potential')."""

from __future__ import annotations

from pathlib import Path

from app.codeguard import engine
from app.codeguard.inventory import build_inventory
from app.codeguard.taint_lexical import analyze

VULN = """#import <Foundation/Foundation.h>

@implementation Handler

- (void)handleRequest:(NSString *)name url:(NSString *)target {
    NSString *cmd = [NSString stringWithFormat:@"ls %@", name];
    system([cmd UTF8String]);
    NSString *q = [NSString stringWithFormat:@"SELECT * FROM t WHERE n = '%@'", name];
    [db executeQuery:q];
    NSData *d = [[NSFileManager defaultManager] contentsAtPath:name];
    NSURL *u = [NSURL URLWithString:target];
    [webView loadHTMLString:name baseURL:nil];
}

@end
"""

SAFE = """#import <Foundation/Foundation.h>

@implementation Handler

- (void)handleRequest:(NSString *)name count:(NSString *)countStr {
    NSInteger k = [countStr intValue];
    NSString *cmd = [NSString stringWithFormat:@"head -n %ld log", (long)k];
    system([cmd UTF8String]);
    NSString *base = [name lastPathComponent];
    [[NSFileManager defaultManager] contentsAtPath:base];
    system("ls /tmp");
    // system([name UTF8String]);
}

- (void)helper:(NSString *)value {
    system([value UTF8String]);
}

@end
"""

PROCESS = """#import <Foundation/Foundation.h>

int main(int argc, const char *argv[]) {
    NSString *target = [NSString stringWithUTF8String:argv[1]];
    NSTask *task = [[NSTask alloc] init];
    [task setLaunchPath:@"/bin/sh"];
    [task setArguments:@[@"-c", target]];
    return 0;
}
"""


def _write(root: Path, name: str, text: str) -> None:
    (root / name).write_text(text, encoding="utf-8")


def test_objc_files_are_inventoried_and_matlab_dot_m_is_not_mistaken_for_it(tmp_path: Path) -> None:
    _write(tmp_path, "Handler.m", VULN)
    _write(tmp_path, "Bridge.mm", PROCESS)
    _write(tmp_path, "analysis.m", "function y = f(x)\n  y = x + 1;\nend\n")
    _write(tmp_path, "x.dart", "void main() {}\n")
    cov = build_inventory(tmp_path).coverage()
    assert cov["languages"]["objective-c"]["files"] == 2
    unsupported = cov["unsupported_source_files"]
    assert unsupported["dart"] == 1 and unsupported["non-objective-c .m file (MATLAB/other)"] == 1


def test_objc_entry_point_parameters_reach_each_sink_class_as_potential_only(tmp_path: Path) -> None:
    _write(tmp_path, "Handler.m", VULN)
    findings = analyze(build_inventory(tmp_path).files)
    by_class = {f.extra["vuln_class"]: f.line for f in findings}
    assert {"command_injection", "sql_injection", "path_traversal", "ssrf", "xss"} <= set(by_class)
    assert by_class["command_injection"] == 7 and by_class["sql_injection"] == 9
    assert all(f.confidence == "potential" and f.extra["analysis"] == "lexical" for f in findings)


def test_objc_numeric_conversion_lastpathcomponent_literals_helpers_and_comments_are_quiet(tmp_path: Path) -> None:
    _write(tmp_path, "Handler.m", SAFE)
    assert [(f.extra["vuln_class"], f.line) for f in analyze(build_inventory(tmp_path).files)] == []


def test_objc_argv_reaches_nstask_arguments(tmp_path: Path) -> None:
    _write(tmp_path, "main.m", PROCESS)
    findings = analyze(build_inventory(tmp_path).files)
    assert [(f.extra["vuln_class"], f.line) for f in findings] == [("command_injection", 7)]


def test_objc_taint_does_not_leak_between_methods(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "a.m",
        "@implementation A\n- (void)handleRequest:(NSString *)x {\n    NSString *y = x;\n}\n"
        "- (void)other {\n    system([y UTF8String]);\n}\n@end\n",
    )
    assert analyze(build_inventory(tmp_path).files) == []


def test_objc_runs_through_the_full_engine_without_failed_engines(tmp_path: Path) -> None:
    _write(tmp_path, "Handler.m", VULN)
    res = engine.run_scan(tmp_path, list(engine.ALL_ENGINES), checkpoint=lambda: None)
    assert res.failed_engines == []
    assert any(f.path == "Handler.m" and f.extra.get("vuln_class") == "command_injection" for f in res.findings)
