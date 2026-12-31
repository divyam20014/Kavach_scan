"""The `kavach` command: scan, init, rules, doctor.

`kavach scan` is the CodeGuard CI gate (`codeguard.ci.run`) with a repository config file, an
offline advisory snapshot for dependency scanning, and changed-file modes for hooks.
Nothing is fetched."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from app import __version__
from app.codeguard import ci, engine
from app.codeguard.rules import CATALOG_VERSION
from app.kavach import changed, config
from app.storage.atomic import ensure_dir, write_bytes_to_external_path

DEPENDENCY_HINT = "pass --advisory-data-dir to scan dependencies"
SEVERITIES = ("critical", "high", "medium", "low", "informational")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="kavach", description="Local-first repository security scanner"
    )
    p.add_argument(
        "--version",
        action="version",
        version=f"kavach {__version__} (rule catalog {CATALOG_VERSION})",
    )
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="scan a checkout and gate on the result")
    s.add_argument(
        "path", nargs="?", default=".", help="checkout to scan (default: current directory)"
    )
    s.add_argument("--config", help="config file (default: .kavach.json in the scan root)")
    s.add_argument("--baseline", help="baseline file written by an earlier run")
    s.add_argument("--write-baseline", metavar="FILE", help="write this run as the new baseline")
    s.add_argument("--fail-on", help="lowest severity that fails the gate (default: high)")
    s.add_argument("--min-confidence", help="lowest confidence that counts (default: potential)")
    s.add_argument("--engines", help="comma-separated engine names (default: all)")
    s.add_argument(
        "--exclude", action="append", default=[], help="path prefix to skip (repeatable)"
    )
    s.add_argument(
        "--allow-incomplete",
        action="store_true",
        default=None,
        help="exit 0 when the gate passes although an engine failed",
    )
    s.add_argument(
        "--no-triage",
        action="store_true",
        default=None,
        help="report every finding; do not hide test, docs, generated and unused-dependency findings",
    )
    s.add_argument(
        "--advisory-data-dir",
        help="Kavach data directory holding an installed advisory snapshot (enables dependency scanning)",
    )
    s.add_argument(
        "--staged",
        action="store_true",
        help="report only findings in staged files (for a pre-commit hook)",
    )
    s.add_argument(
        "--changed-since", metavar="REF", help="report only findings in files changed since REF"
    )
    s.add_argument("--sarif", metavar="FILE", help="write SARIF 2.1.0")
    s.add_argument("--markdown", metavar="FILE", help="write a Markdown summary")
    s.add_argument("--json", metavar="FILE", help="write the full result as JSON")
    s.add_argument("--commit", help="commit id to record")
    s.add_argument("--branch", help="branch name to record")
    s.add_argument("--quiet", action="store_true", help="print only the verdict line")
    i = sub.add_parser(
        "init", help="write a starter .kavach.json and optional CI / pre-commit templates"
    )
    i.add_argument(
        "path", nargs="?", default=".", help="repository root (default: current directory)"
    )
    i.add_argument(
        "--with",
        dest="templates",
        action="append",
        default=[],
        metavar="NAME",
        help="also write a template: ci-github, ci-gitlab or pre-commit (repeatable)",
    )
    i.add_argument("--force", action="store_true", help="overwrite files that already exist")
    r = sub.add_parser("rules", help="list every shipped rule")
    r.add_argument("--json", action="store_true", help="print JSON")
    d = sub.add_parser(
        "doctor", help="check the install, the config and the advisory snapshot (offline)"
    )
    d.add_argument(
        "path", nargs="?", default=".", help="repository root (default: current directory)"
    )
    d.add_argument(
        "--advisory-data-dir", help="Kavach data directory to check for an installed snapshot"
    )
    return p


def _err(msg: str) -> int:
    print(f"error: {msg}", file=sys.stderr)
    return ci.EXIT_USAGE


def _rel(root: Path, value: str | None) -> Path | None:
    """A config path: relative values are taken from the scan root."""
    if not value:
        return None
    p = Path(value)
    return p if p.is_absolute() else root / p


def _pick(root: Path, flag: str | None, cfg_value: str | None) -> Path | None:
    """A command-line path is taken as given (relative to the working directory); a config one
    is relative to the scan root."""
    return Path(flag) if flag else _rel(root, cfg_value)


def _summary(result: ci.CiResult, notes: list[str], limited: int | None, quiet: bool) -> list[str]:
    g = result.gate
    lines = [
        f"kavach: {g['status'].upper()} ({len(result.findings)} finding(s); {g['failing_findings']} failing the gate)"
    ]
    if quiet:
        return lines + [f"note: {n}" for n in notes]
    by = {s: sum(1 for f in result.findings if f["severity"] == s) for s in SEVERITIES}
    lines.append(
        "findings: " + ", ".join(f"{n} {s}" for s, n in by.items() if n)
        if result.findings
        else "findings: none"
    )
    if result.hidden_by_triage:
        lines.append(
            f"{result.hidden_by_triage} hidden by triage (run with --no-triage to see them)"
        )
    if limited is not None:
        lines.append(f"limited to {limited} changed file(s)")
    lines += [f"  - {r}" for r in g["reasons"]]
    lines += [f"note: {n}" for n in notes]
    return lines


def scan(args: argparse.Namespace) -> int:
    root = Path(args.path)
    try:
        cfg = config.load(root, Path(args.config) if args.config else None)
    except config.ConfigError as exc:
        return _err(str(exc))
    if args.staged and args.changed_since:
        return _err("use --staged or --changed-since, not both")
    if (args.staged or args.changed_since) and args.write_baseline:
        return _err(
            "--write-baseline cannot be combined with --staged or --changed-since: a baseline from a filtered run would drop every other finding"
        )
    engines_opt = (
        [e.strip() for e in args.engines.split(",") if e.strip()]
        if args.engines
        else cfg.get("engines")
    )
    exclude = list(args.exclude) or list(cfg.get("exclude", []))
    allow_incomplete = bool(
        args.allow_incomplete
        if args.allow_incomplete is not None
        else cfg.get("allow_incomplete", False)
    )
    fail_on = args.fail_on or cfg.get("fail_on", "high")
    min_conf = args.min_confidence or cfg.get("min_confidence", "potential")
    triage = False if args.no_triage else bool(cfg.get("triage", True))
    baseline, adv_dir = (
        _pick(root, args.baseline, cfg.get("baseline")),
        _pick(root, args.advisory_data_dir, cfg.get("advisory_data_dir")),
    )
    outputs = {k: _pick(root, getattr(args, k), cfg.get(k)) for k in ("sarif", "markdown", "json")}
    store: Any = None
    if adv_dir is not None:
        from app.advisory.snapshot import SnapshotError
        from app.advisory.store import AdvisoryStore

        if not adv_dir.is_dir() or not AdvisoryStore(adv_dir).status().installed:
            return _err(f"no advisory snapshot is installed in {adv_dir}")
        store = AdvisoryStore(adv_dir)
        try:
            store.verify()
        except SnapshotError as exc:
            return _err(f"the advisory snapshot in {adv_dir} failed verification ({exc})")
    only: frozenset[str] | None = None
    try:
        if args.staged:
            only = changed.staged(root)
        elif args.changed_since:
            only = changed.since(root, args.changed_since)
    except changed.GitError as exc:
        return _err(str(exc))
    context = ci.detect_context()
    if args.commit:
        context["commit"] = args.commit
    if args.branch:
        context["branch"] = args.branch
    try:
        result = ci.run(
            root,
            engines=tuple(engines_opt) if engines_opt else engine.DEFAULT_ENGINES,
            exclude=tuple(exclude),
            baseline=baseline,
            fail_on=fail_on,
            min_confidence=min_conf,
            allow_incomplete=allow_incomplete,
            context=context,
            triage=triage,
            advisories=store,
            only_paths=only,
            dependency_hint=DEPENDENCY_HINT,
        )
    except ci.CiError as exc:
        return _err(str(exc))
    docs = {
        "sarif": json.dumps(result.sarif, indent=2),
        "markdown": result.markdown,
        "json": json.dumps(result.as_json(), indent=2),
    }
    try:
        for key, target in outputs.items():
            if target is not None:
                write_bytes_to_external_path(target, docs[key].encode("utf-8"))
        if args.write_baseline:
            write_bytes_to_external_path(
                Path(args.write_baseline), json.dumps(result.baseline_doc, indent=2).encode("utf-8")
            )
    except OSError as exc:
        return _err(f"could not write output: {exc}")
    notes = config.weakening(
        {
            "fail_on": fail_on,
            "engines": engines_opt,
            "allow_incomplete": allow_incomplete,
            "exclude": exclude,
        }
    )
    for line in _summary(result, notes, None if only is None else len(only), args.quiet):
        print(line)
    return result.exit_code


def init(args: argparse.Namespace) -> int:
    from app.kavach import templates

    unknown = [n for n in args.templates if n not in templates.FILES]
    if unknown:
        return _err(f"unknown template {unknown[0]!r}; choose from {', '.join(templates.FILES)}")
    root = Path(args.path)
    plan = [(root / config.FILE_NAME, json.dumps(templates.CONFIG, indent=2) + "\n")]
    plan += [
        (root / rel, text)
        for rel, text in (templates.FILES[n] for n in dict.fromkeys(args.templates))
    ]
    clash = [p for p, _ in plan if p.exists()]
    if clash and not args.force:
        return _err(f"{clash[0]} already exists; nothing written (use --force to overwrite)")
    try:
        for path, text in plan:
            ensure_dir(path.parent, parents=True)
            write_bytes_to_external_path(path, text.encode("utf-8"))
            print(f"wrote {path}")
    except OSError as exc:
        return _err(
            f"could not write {exc.filename or 'a file'}: {exc.strerror or exc.__class__.__name__}"
        )
    return 0


def rules(args: argparse.Namespace) -> int:
    from app.codeguard import rules as cg_rules
    from app.ruleengine import engine as rule_engine

    items = sorted([*cg_rules.catalog(), *rule_engine.catalog()], key=lambda d: d["id"])
    if args.json:
        print(json.dumps(items, indent=2))
        return 0
    for i in items:
        langs = ",".join(i["languages"])
        print(f"{i['id']}  {i['severity']:<13} {i['confidence']:<12} {langs:<24} {i['title']}")
    return 0


def doctor_cmd(args: argparse.Namespace) -> int:
    from app.kavach import doctor

    code, lines = doctor.run(
        Path(args.path), Path(args.advisory_data_dir) if args.advisory_data_dir else None
    )
    print("\n".join(lines))
    return code


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    handlers = {"scan": scan, "init": init, "rules": rules, "doctor": doctor_cmd}
    return handlers[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
