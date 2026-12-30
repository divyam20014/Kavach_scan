"""Scoreboard output: Markdown for people, JSON for tools. Secret values never appear."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from bench.model import BenchFinding
from bench.runners import RunResult
from bench.score import Score

NA = "n/a"


def _pct(v: float | None) -> str:
    return NA if v is None else f"{v * 100:.1f}%"


def _num(v: float | None) -> str:
    return NA if v is None else f"{v:.1f}"


def render_markdown(
    dataset: str,
    area: str,
    rows: list[Score],
    not_run: list[str],
    unique: dict[str, tuple[int, int]],
    seconds: dict[str, float] | None = None,
    notes: list[str] | None = None,
) -> str:
    """One dataset section. `unique[tool] = (only Kavach, only that tool)`."""
    secs = seconds or {}
    lines = [
        f"## {dataset} ({area})",
        "",
        "| Tool | Recall | Precision | Findings/KLOC | Seconds |",
        "|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| {r.tool} | {_pct(r.recall)} | {_pct(r.precision)} | {_num(r.per_kloc)} "
            f"| {_num(secs.get(r.tool))} |"
        )
    if notes:
        lines += ["", *[f"Warning: {n}" for n in notes]]
    if unique:
        lines.append("")
        lines += [
            f"vs {tool} — Only Kavach: {mine} · Only {tool}: {theirs}"
            for tool, (mine, theirs) in unique.items()
        ]
    if not_run:
        lines += ["", f"Not run: {', '.join(not_run)}"]
    return "\n".join(lines) + "\n"


def _finding(f: BenchFinding) -> dict[str, Any]:
    out: dict[str, Any] = {
        "path": f.path,
        "line": f.line,
        "rule": f.rule,
        "vuln_class": f.vuln_class,
    }
    if f.package:
        out.update(package=f.package, version=f.version, advisory=f.advisory)
    if f.secret_preview:
        out["secret_preview"] = f.secret_preview
    return out


def render_json(
    dataset: str,
    area: str,
    kloc: float,
    rows: list[Score],
    runs: list[RunResult],
    unique_findings: dict[str, tuple[list[BenchFinding], list[BenchFinding]]],
) -> dict[str, Any]:
    return {
        "dataset": dataset,
        "area": area,
        "kloc": kloc,
        "rows": [asdict(r) for r in rows],
        "runs": [
            {
                "tool": r.tool,
                "status": r.status,
                "seconds": r.seconds,
                "version": r.version,
                "detail": r.detail,
                "findings": len(r.findings),
            }
            for r in runs
        ],
        "unique": {
            tool: {
                "only_kavach": [_finding(f) for f in mine],
                "only_tool": [_finding(f) for f in theirs],
            }
            for tool, (mine, theirs) in unique_findings.items()
        },
    }
