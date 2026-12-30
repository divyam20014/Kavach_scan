"""Benchmark harness: matching findings against answer keys and against each other."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from bench.model import AnswerItem, BenchFinding  # noqa: E402
from bench.score import head_to_head, matches, score  # noqa: E402


def _f(path: str = "a.py", line: int = 10, cls: str = "cwe-89", area: str = "sast", **kw):  # type: ignore[no-untyped-def]
    return BenchFinding(tool="t", area=area, path=path, line=line, rule="r", vuln_class=cls, **kw)  # type: ignore[arg-type]


def _a(path: str = "a.py", line: int = 10, cls: str = "cwe-89", area: str = "sast", **kw):  # type: ignore[no-untyped-def]
    return AnswerItem(area=area, path=path, line=line, vuln_class=cls, **kw)  # type: ignore[arg-type]


def test_recall_and_precision_basic() -> None:
    key = [_a(line=10), _a(line=20), _a(line=30), _a(line=40)]
    found = [_f(line=10), _f(line=21), _f(line=30), _f(line=100), _f(path="zzz.py", line=1)]
    s = score("t", "sast", found, key, kloc=1.0)
    assert (s.true_positives, s.answer_total, s.reported) == (3, 4, 5)
    assert s.recall == 0.75
    assert s.precision == 0.6


def test_duplicate_findings_count_key_item_once() -> None:
    s = score("t", "sast", [_f(line=10), _f(line=11)], [_a(line=10)], kloc=1.0)
    assert s.true_positives == 1
    assert s.recall == 1.0


def test_line_tolerance_boundary() -> None:
    assert matches(_f(line=13), _a(line=10)) is True
    assert matches(_f(line=14), _a(line=10)) is False
    assert matches(_f(line=500), _a(line=0)) is True  # key line 0 means any line


def test_zero_reported_gives_none_precision() -> None:
    s = score("t", "sast", [], [_a()], kloc=1.0)
    assert s.precision is None
    assert s.recall == 0.0


def test_empty_key_gives_none_recall() -> None:
    s = score("t", "sast", [_f()], [], kloc=1.0)
    assert s.recall is None
    assert s.precision == 0.0


def test_other_area_findings_are_not_counted() -> None:
    s = score("t", "sast", [_f(), _f(area="secrets", cls="secret")], [_a()], kloc=1.0)
    assert s.reported == 1


def test_sca_requires_same_package_and_advisory() -> None:
    key = _a(path="package-lock.json", line=0, cls="dependency", area="sca",
             package="lodash", advisory="CVE-2021-23337")
    ok = _f(path="package-lock.json", line=0, cls="dependency", area="sca",
            package="Lodash", advisory="CVE-2021-23337")
    other_pkg = _f(path="package-lock.json", line=0, cls="dependency", area="sca",
                   package="express", advisory="CVE-2021-23337")
    other_cve = _f(path="package-lock.json", line=0, cls="dependency", area="sca",
                   package="lodash", advisory="CVE-2020-8203")
    assert matches(ok, key) is True
    assert matches(other_pkg, key) is False
    assert matches(other_cve, key) is False


def test_class_must_match() -> None:
    assert matches(_f(cls="cwe-79"), _a(cls="cwe-89")) is False


def test_path_suffix_match_with_windows_separators() -> None:
    assert matches(_f(path="repo/src/app/db.py"), _a(path="src\\app\\db.py")) is True
    assert matches(_f(path="xsrc/app/db.py"), _a(path="src/app/db.py")) is False


def test_head_to_head_lists_unique_findings() -> None:
    ours = [_f(path="a.py", line=10), _f(path="b.py", line=5)]
    theirs = [_f(path="a.py", line=12), _f(path="c.py", line=7)]
    only_ours, only_theirs = head_to_head(ours, theirs)
    assert [f.path for f in only_ours] == ["b.py"]
    assert [f.path for f in only_theirs] == ["c.py"]


def test_per_kloc() -> None:
    found = [_f(line=i) for i in range(10)]
    assert score("t", "sast", found, [_a()], kloc=2.0).per_kloc == 5.0
    assert score("t", "sast", found, [_a()], kloc=0).per_kloc is None


def test_head_to_head_does_not_merge_same_named_files_in_different_directories() -> None:
    only_ours, only_theirs = head_to_head([_f(path="index.js", line=10)],
                                          [_f(path="src/index.js", line=10)])
    assert len(only_ours) == 1 and len(only_theirs) == 1


def test_head_to_head_sca_requires_same_file() -> None:
    a = _f(path="package.json", line=0, cls="dependency", area="sca", package="x", advisory="CVE-1")
    b = _f(path="web/package.json", line=0, cls="dependency", area="sca", package="x", advisory="CVE-1")
    only_ours, only_theirs = head_to_head([a], [b])
    assert len(only_ours) == 1 and len(only_theirs) == 1


def test_vuln_class_comparison_ignores_case() -> None:
    assert matches(_f(cls="cwe-89"), _a(cls="CWE-89")) is True
