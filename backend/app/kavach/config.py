"""`.kavach.json`: the repository's defaults for `kavach scan`.

Read with `json.loads` only. Unknown keys, wrong types, an oversize file and a relative path
that leaves the scan root (symlinks included) are errors, so a typo cannot silently change
what a gate does."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from app.codeguard import engine
from app.codeguard.ci import CONF_RANK
from app.codeguard.intel.baseline import SEV_RANK

FILE_NAME = ".kavach.json"
MAX_BYTES = 64 * 1024
PATH_KEYS = ("baseline", "advisory_data_dir", "sarif", "markdown", "json")
KEYS: dict[str, type] = {
    "fail_on": str,
    "min_confidence": str,
    "engines": list,
    "exclude": list,
    "allow_incomplete": bool,
    "triage": bool,
    "baseline": str,
    "advisory_data_dir": str,
    "sarif": str,
    "markdown": str,
    "json": str,
}


class ConfigError(Exception):
    """The config file is unusable; the message says which key or why."""


def _inside(root: Path, value: str) -> bool:
    p = Path(value)
    if p.is_absolute():
        return True
    try:
        (root / p).resolve().relative_to(root.resolve())
    except ValueError:
        return False
    return True


def load(root: Path, explicit: Path | None = None) -> dict[str, Any]:
    path = explicit if explicit is not None else root / FILE_NAME
    if not path.is_file():
        if explicit is not None:
            raise ConfigError(f"config file not found: {path}")
        return {}
    try:
        if path.stat().st_size > MAX_BYTES:
            raise ConfigError(f"{path.name}: larger than {MAX_BYTES} bytes")
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigError(f"{path.name}: unreadable ({exc.__class__.__name__})") from exc
    if not isinstance(doc, dict):
        raise ConfigError(f"{path.name}: expected a JSON object")
    for key, value in doc.items():
        want = KEYS.get(key)
        if want is None:
            raise ConfigError(f"{path.name}: unknown key {key!r}")
        if not isinstance(value, want) or (
            want is list and not all(isinstance(i, str) for i in value)
        ):
            raise ConfigError(
                f"{path.name}: {key} must be {'a list of text' if want is list else want.__name__}"
            )
    if "fail_on" in doc and doc["fail_on"] not in SEV_RANK:
        raise ConfigError(f"{path.name}: fail_on must be one of {', '.join(SEV_RANK)}")
    if "min_confidence" in doc and doc["min_confidence"] not in CONF_RANK:
        raise ConfigError(f"{path.name}: min_confidence must be one of {', '.join(CONF_RANK)}")
    for key in PATH_KEYS:
        if key in doc and not _inside(root, doc[key]):
            raise ConfigError(f"{path.name}: {key} points outside the scan root")
    return doc


def weakening(opts: dict[str, Any]) -> list[str]:
    """Notices for settings that make the gate weaker than the built-in defaults."""
    notes: list[str] = []
    if opts.get("fail_on") == "critical":
        notes.append("fail_on is critical: high findings no longer fail the gate")
    if opts.get("min_confidence") in ("probable", "confirmed"):
        notes.append(
            f"min_confidence is {opts['min_confidence']}: "
            "lower-confidence findings no longer fail the gate"
        )
    engines = opts.get("engines")
    if engines and set(engines) < set(engine.DEFAULT_ENGINES):
        notes.append(
            f"only {len(set(engines))} of {len(engine.DEFAULT_ENGINES)} engines are enabled"
        )
    if opts.get("allow_incomplete"):
        notes.append("allow_incomplete is on: a scan with a failed engine can still pass")
    if opts.get("exclude"):
        notes.append(f"{len(opts['exclude'])} path prefix(es) excluded from the scan")
    return notes
