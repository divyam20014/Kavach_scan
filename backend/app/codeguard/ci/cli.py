"""Command-line front end for `python -m app codeguard-ci` (argument definitions and the command body)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from app.codeguard import ci, engine
from app.storage.atomic import write_bytes_to_external_path


def add_arguments(p: argparse.ArgumentParser) -> None:
    p.add_argument("path", nargs="?", default=".", help="checkout to scan (default: current directory)")
    p.add_argument("--baseline", help="baseline file written by an earlier run (--write-baseline)")
    p.add_argument("--write-baseline", metavar="FILE", help="write this run as the new baseline (never done implicitly)")
    p.add_argument("--fail-on", default="high", help="lowest severity that fails the gate: critical|high|medium|low|informational (default: high)")
    p.add_argument("--min-confidence", default="potential", help="lowest confidence that counts: confirmed|probable|potential|needs_review (default: potential)")
    p.add_argument("--engines", help="comma-separated engine names (default: all)")
    p.add_argument("--exclude", action="append", default=[], help="path prefix to skip (repeatable)")
    p.add_argument("--no-triage", action="store_true", help="report every finding: do not hide test, docs, generated-code and unused-dependency findings")
    p.add_argument("--allow-incomplete", action="store_true", help="exit 0 when the gate passes even though an engine failed")
    p.add_argument("--sarif", metavar="FILE", help="write SARIF 2.1.0")
    p.add_argument("--markdown", metavar="FILE", help="write a Markdown summary for a PR comment or job summary")
    p.add_argument("--json", metavar="FILE", help="write the full result as JSON")
    p.add_argument("--commit", help="commit id to record (default: from CI environment variables)")
    p.add_argument("--branch", help="branch name to record (default: from CI environment variables)")


def run(args: argparse.Namespace) -> int:
    context = ci.detect_context()
    if args.commit:
        context["commit"] = args.commit
    if args.branch:
        context["branch"] = args.branch
    try:
        engines = tuple(e.strip() for e in args.engines.split(",") if e.strip()) if args.engines else engine.DEFAULT_ENGINES
        result = ci.run(Path(args.path), engines=engines, exclude=tuple(args.exclude), baseline=Path(args.baseline) if args.baseline else None,
                        fail_on=args.fail_on, min_confidence=args.min_confidence, allow_incomplete=args.allow_incomplete, context=context,
                        triage=not args.no_triage)
    except ci.CiError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return ci.EXIT_USAGE
    outputs = ((args.sarif, json.dumps(result.sarif, indent=2)), (args.markdown, result.markdown),
               (args.json, json.dumps(result.as_json(), indent=2)), (args.write_baseline, json.dumps(result.baseline_doc, indent=2)))
    try:
        for target, text in outputs:
            if target:
                write_bytes_to_external_path(Path(target), text.encode("utf-8"))
    except OSError as exc:
        print(f"error: could not write output: {exc}", file=sys.stderr)
        return ci.EXIT_USAGE
    g = result.gate
    print(f"codeguard-ci: {g['status'].upper()} ({len(result.findings)} finding(s) in this run; {g['failing_findings']} failing the gate)")
    for r in g["reasons"]:
        print(f"  - {r}")
    return result.exit_code
