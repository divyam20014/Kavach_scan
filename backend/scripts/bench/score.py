"""Matching findings against an answer key, and against another tool's findings."""

from __future__ import annotations

from dataclasses import dataclass

from bench.model import AnswerItem, Area, BenchFinding, normalize_path

TOLERANCE = 3


def _path_matches(found: str, wanted: str) -> bool:
    f, w = normalize_path(found), normalize_path(wanted)
    return f == w or f.endswith("/" + w)


def _same_dependency(a: BenchFinding | AnswerItem, b: BenchFinding | AnswerItem) -> bool:
    if a.package.lower() != b.package.lower():
        return False
    return not (a.advisory and b.advisory and a.advisory != b.advisory)


def matches(f: BenchFinding, a: AnswerItem, tolerance: int = TOLERANCE) -> bool:
    """True when `f` reports what the answer-key item `a` plants."""
    if f.area != a.area or not _path_matches(f.path, a.path):
        return False
    if a.area == "sca":
        # a key item that names an advisory is only met by that advisory
        return _same_dependency(f, a) and (not a.advisory or f.advisory == a.advisory)
    if a.line and abs(f.line - a.line) > tolerance:
        return False
    return f.vuln_class == a.vuln_class


@dataclass(frozen=True)
class Score:
    tool: str
    area: Area
    true_positives: int
    answer_total: int
    reported: int
    recall: float | None
    precision: float | None
    per_kloc: float | None


def score(
    tool: str, area: Area, found: list[BenchFinding], key: list[AnswerItem], kloc: float
) -> Score:
    reported = [f for f in found if f.area == area]
    items = [a for a in key if a.area == area]
    met = sum(1 for a in items if any(matches(f, a) for f in reported))
    correct = sum(1 for f in reported if any(matches(f, a) for a in items))
    return Score(
        tool=tool,
        area=area,
        true_positives=met,
        answer_total=len(items),
        reported=len(reported),
        recall=met / len(items) if items else None,
        precision=correct / len(reported) if reported else None,
        per_kloc=len(reported) / kloc if kloc > 0 else None,
    )


def _same_location(a: BenchFinding, b: BenchFinding) -> bool:
    if a.area != b.area or not (_path_matches(a.path, b.path) or _path_matches(b.path, a.path)):
        return False
    if a.area == "sca":
        return _same_dependency(a, b)
    return abs(a.line - b.line) <= TOLERANCE


def head_to_head(
    ours: list[BenchFinding], theirs: list[BenchFinding]
) -> tuple[list[BenchFinding], list[BenchFinding]]:
    """`(only_ours, only_theirs)`: findings with no counterpart at the same place in the other."""
    only_ours = [f for f in ours if not any(_same_location(f, g) for g in theirs)]
    only_theirs = [g for g in theirs if not any(_same_location(f, g) for f in ours)]
    return only_ours, only_theirs
