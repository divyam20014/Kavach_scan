"""Head-to-head benchmark: Kavach against optional reference tools on the same datasets.

    python -I scripts/bench_cli.py --corpora D:/corpora --seed-secrets
    python -I scripts/bench_cli.py --corpora D:/corpora --tools kavach,semgrep --rules-dir D:/rules

Reference tools are optional and only run offline: Semgrep needs local rule files (--rules-dir),
Trivy a database already on disk (--trivy-cache). Nothing is downloaded. Exit status: 0 when the
harness ran, 2 for a usage error.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _p in (str(_HERE), str(_HERE.parent)):  # `python -I` drops the script directory
    if _p not in sys.path:
        sys.path.insert(0, _p)

from bench.datasets import (  # noqa: E402
    Dataset,
    count_kloc,
    load_datasets,
    seed_rules_repo,
    seed_secrets_repo,
)
from bench.model import Area, BenchFinding, BenchInputError  # noqa: E402
from bench.report import render_json, render_markdown  # noqa: E402
from bench.runners import REFERENCE_TOOLS, RunResult, run_tool  # noqa: E402
from bench.score import Score, head_to_head, score  # noqa: E402

BACKEND = _HERE.parent
MANIFEST = BACKEND / "tests" / "codeguard_corpus" / "bench_datasets.json"
BASELINE = BACKEND / "tests" / "bench_baseline.json"
OUT = BACKEND / "tests" / "bench_data" / "out"
TOOLS = ("kavach", *REFERENCE_TOOLS)
AREAS = ("sast", "sca", "secrets")


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="bench_cli", description=__doc__.split("\n\n")[0])
    p.add_argument("--corpora", type=Path, help="directory holding the dataset checkouts")
    p.add_argument("--manifest", type=Path, default=MANIFEST)
    p.add_argument("--areas", default=",".join(AREAS))
    p.add_argument("--tools", default=",".join(TOOLS))
    p.add_argument("--seed-secrets", action="store_true", help="add the generated secrets dataset")
    p.add_argument("--seed-rules", action="store_true", help="add the generated rules dataset")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--rules-dir", type=Path, help="local Semgrep rule files")
    p.add_argument(
        "--advisory-data-dir",
        type=Path,
        help="Kavach data directory with an installed advisory snapshot (used for the sca area)",
    )
    p.add_argument("--trivy-cache", type=Path, help="Trivy cache dir holding db/trivy.db")
    p.add_argument("--out", type=Path, default=OUT)
    p.add_argument("--baseline", type=Path, default=BASELINE)
    p.add_argument("--update-baseline", action="store_true")
    return p


def _split(
    value: str, allowed: tuple[str, ...], what: str, parser: argparse.ArgumentParser
) -> list[str]:
    items = [v.strip() for v in value.split(",") if v.strip()]
    for item in items:
        if item not in allowed:
            parser.error(f"unknown {what} {item!r}; choose from {', '.join(allowed)}")
    return items


def _datasets(args: argparse.Namespace, areas: list[str]) -> tuple[list[Dataset], list[str]]:
    found: list[Dataset] = []
    skipped: list[str] = []
    if args.corpora and args.manifest.exists():
        found, skipped = load_datasets(args.manifest, args.corpora)
    if args.seed_secrets:
        dest = args.out / f"seeded-secrets-{args.seed}"
        key = seed_secrets_repo(dest, args.seed)
        found.append(Dataset("seeded-secrets", "secrets", dest, key, count_kloc(dest)))
    if args.seed_rules:
        dest = args.out / f"seeded-rules-{args.seed}"
        key = seed_rules_repo(dest, args.seed)
        found.append(Dataset("seeded-rules", "sast", dest, key, count_kloc(dest)))
    return [d for d in found if d.area in areas], skipped


def _run_dataset(
    ds: Dataset, tools: list[str], args: argparse.Namespace
) -> tuple[
    list[Score],
    list[RunResult],
    list[str],
    dict[str, tuple[list[BenchFinding], list[BenchFinding]]],
]:
    runs: list[RunResult] = []
    for tool in tools:
        area: Area = ds.area
        runs.append(
            run_tool(
                tool,
                area,
                ds.root,
                rules_dir=args.rules_dir,
                cache_dir=args.trivy_cache,
                advisory_data_dir=args.advisory_data_dir,
            )
        )
    rows = [score(r.tool, ds.area, r.findings, ds.key, ds.kloc) for r in runs if r.status == "ok"]
    not_run = [
        f"{r.tool} ({r.detail or r.status})"
        for r in runs
        if r.status != "ok" and "does not cover" not in r.detail
    ]
    ours = next((r.findings for r in runs if r.tool == "kavach" and r.status == "ok"), None)
    unique = {}
    if ours is not None:
        for r in runs:
            if r.tool != "kavach" and r.status == "ok":
                unique[r.tool] = head_to_head(ours, r.findings)
    return rows, runs, not_run, unique


def _baseline_problem(baseline: dict[str, object], partial: bool) -> str:
    if partial:
        return "a Kavach engine failed, so the numbers are partial"
    if not baseline:
        return "this run produced no Kavach result to record"
    return ""


def _merge_baseline(path: Path, fresh: dict[str, object]) -> None:
    """Update only the datasets this run scored; keep every other recorded dataset."""
    existing: dict[str, object] = {}
    if path.exists():
        try:
            existing = dict(json.loads(path.read_text(encoding="utf-8")).get("datasets", {}))
        except (OSError, ValueError, AttributeError):
            existing = {}
    existing.update(fresh)
    path.write_text(
        json.dumps({"datasets": existing}, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    try:
        args = parser.parse_args(argv)
        tools = _split(args.tools, TOOLS, "tool", parser)
        areas = _split(args.areas, AREAS, "area", parser)
        if not args.corpora and not args.seed_secrets and not args.seed_rules:
            parser.error("give --corpora DIR, or --seed-secrets / --seed-rules for a generated set")
    except SystemExit as exc:
        return int(exc.code or 0)
    try:
        datasets, skipped = _datasets(args, areas)
    except BenchInputError as exc:
        print(f"bench: {exc}", file=sys.stderr)
        return 2
    args.out.mkdir(parents=True, exist_ok=True)
    sections = ["# Benchmark scoreboard\n"]
    docs: list[dict[str, object]] = []
    baseline: dict[str, object] = {}
    partial = False
    for ds in datasets:
        rows, runs, not_run, unique = _run_dataset(ds, tools, args)
        secs = {r.tool: r.seconds for r in runs if r.status == "ok"}
        notes = [
            f"{r.tool}: {r.detail} — scores are partial"
            for r in runs
            if r.status == "ok" and r.detail
        ]
        partial = partial or any(r.tool == "kavach" for r in runs if r.status == "ok" and r.detail)
        sections.append(
            render_markdown(
                ds.name,
                ds.area,
                rows,
                not_run,
                {t: (len(a), len(b)) for t, (a, b) in unique.items()},
                secs,
                notes,
            )
        )
        docs.append(render_json(ds.name, ds.area, ds.kloc, rows, runs, unique))
        mine = next((r for r in rows if r.tool == "kavach"), None)
        if mine:
            baseline[ds.name] = {
                "area": ds.area,
                "recall": mine.recall,
                "precision": mine.precision,
                "reported": mine.reported,
                "answer_total": mine.answer_total,
                "per_kloc": mine.per_kloc,
                "seconds": secs.get("kavach"),
            }
    if skipped:
        sections.append("Skipped datasets (not on disk): " + ", ".join(skipped) + "\n")
    (args.out / "scoreboard.md").write_text("\n".join(sections), encoding="utf-8")
    (args.out / "scoreboard.json").write_text(
        json.dumps({"datasets": docs, "skipped": skipped}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    if args.update_baseline:
        problem = _baseline_problem(baseline, partial)
        if problem:
            print(f"bench: baseline not updated: {problem}", file=sys.stderr)
            print("\n".join(sections))
            return 2
        _merge_baseline(args.baseline, baseline)
    print("\n".join(sections))
    return 0


if __name__ == "__main__":
    sys.exit(main())
