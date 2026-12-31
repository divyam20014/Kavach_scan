"""`kavach doctor`: offline checks that the install, the config and the snapshot are usable."""

from __future__ import annotations

from pathlib import Path

from app import __version__
from app.codeguard.rules import CATALOG_VERSION
from app.integrations.process import find_executable
from app.kavach import config

STALE_AFTER_DAYS = 30


def run(root: Path, advisory_dir: Path | None) -> tuple[int, list[str]]:
    """Returns (exit code, report lines). Only a bad config, a grammar that fails to load, or an
    unusable snapshot (when a directory was given) is a problem; a stale snapshot is a warning."""
    lines = [f"kavach {__version__} (rule catalog {CATALOG_VERSION})"]
    problems = 0
    try:
        cfg = config.load(root)
        lines.append(
            f"ok: config ({len(cfg)} key(s) set)" if cfg else "ok: config (none; defaults apply)"
        )
    except config.ConfigError as exc:
        problems += 1
        lines.append(f"problem: config: {exc}")
    from app.ruleengine import grammar

    for name, reason in grammar.available().items():
        if reason:
            problems += 1
            lines.append(f"problem: grammar {name}: {reason}")
        else:
            lines.append(f"ok: grammar {name}")
    lines.append(
        "ok: git found"
        if find_executable(["git"])
        else "note: git not found (--staged and --changed-since need it)"
    )
    if advisory_dir is not None:
        from app.advisory.snapshot import SnapshotError
        from app.advisory.store import AdvisoryStore

        status = (
            AdvisoryStore(advisory_dir, stale_after_days=STALE_AFTER_DAYS).status()
            if advisory_dir.is_dir()
            else None
        )
        if status is None or not status.installed:
            problems += 1
            lines.append(f"problem: snapshot: none installed in {advisory_dir}")
        else:
            try:
                AdvisoryStore(advisory_dir).verify()
            except SnapshotError as exc:
                problems += 1
                lines.append(f"problem: snapshot: failed verification ({exc})")
                return 1, lines
            lines.append(f"ok: snapshot {status.snapshot_version} ({status.age_days} day(s) old)")
            if status.stale:
                lines.append(f"warning: snapshot is stale (over {STALE_AFTER_DAYS} days old)")
    return (1 if problems else 0), lines
