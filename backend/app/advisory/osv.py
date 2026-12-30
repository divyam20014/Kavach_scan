"""Parse one OSV-format advisory (https://ossf.github.io/osv-schema/) into an `Advisory`."""

from __future__ import annotations

import json
from typing import Any

from app.advisory.model import (
    Advisory,
    AffectedPackage,
    AffectedRange,
    Event,
    build_purl,
)

_KINDS = ("introduced", "fixed", "last_affected", "limit")
_RANGE_TYPES = ("SEMVER", "ECOSYSTEM")


class AdvisoryParseError(ValueError):
    """The text is not a usable OSV advisory (not JSON, not an object, or no id)."""


def _str(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _events(raw: Any) -> tuple[Event, ...]:
    out: list[Event] = []
    for item in raw if isinstance(raw, list) else []:
        if not isinstance(item, dict):
            continue
        for kind in _KINDS:
            if isinstance(item.get(kind), str):
                out.append(Event(kind, item[kind]))  # type: ignore[arg-type]
    return tuple(out)


def _package(raw: Any) -> AffectedPackage | None:
    if not isinstance(raw, dict) or not isinstance(raw.get("package"), dict):
        return None
    pkg = raw["package"]
    eco, name = _str(pkg.get("ecosystem")), _str(pkg.get("name"))
    if not eco or not name:
        return None
    ranges = tuple(
        AffectedRange(r["type"], _events(r.get("events")))
        for r in raw.get("ranges") or []
        if isinstance(r, dict) and r.get("type") in _RANGE_TYPES
    )
    versions = tuple(v for v in raw.get("versions") or [] if isinstance(v, str))
    if not ranges and not versions:
        return None
    return AffectedPackage(
        eco, name, _str(pkg.get("purl")) or build_purl(eco, name), ranges, versions
    )


def parse_osv(text: str, source: str = "osv", license: str = "") -> Advisory | None:  # noqa: A002
    """The advisory, or `None` when no affected package has a range or version list we can use.

    Any record whose shape is wrong (not just bad JSON) raises `AdvisoryParseError`.
    """
    try:
        return _parse(text, source, license)
    except (TypeError, AttributeError, KeyError, RecursionError) as exc:
        raise AdvisoryParseError(f"unexpected record shape: {type(exc).__name__}") from exc


def _parse(text: str, source: str, license: str) -> Advisory | None:  # noqa: A002
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AdvisoryParseError(f"not valid JSON: {exc.msg}") from exc
    if not isinstance(data, dict):
        raise AdvisoryParseError("expected a JSON object")
    adv_id = _str(data.get("id"))
    if not adv_id:
        raise AdvisoryParseError("advisory has no id")
    packages = tuple(p for p in map(_package, data.get("affected") or []) if p)
    if not packages:
        return None
    specific = data.get("database_specific")
    specific = specific if isinstance(specific, dict) else {}
    scores = [s.get("score") for s in data.get("severity") or [] if isinstance(s, dict)]
    return Advisory(
        id=adv_id,
        aliases=tuple(a for a in data.get("aliases") or [] if isinstance(a, str)),
        summary=_str(data.get("summary")),
        severity=_str(specific.get("severity")).lower(),
        cvss=next((s for s in scores if isinstance(s, str)), ""),
        cwe=tuple(c for c in specific.get("cwe_ids") or [] if isinstance(c, str)),
        published=_str(data.get("published")),
        modified=_str(data.get("modified")),
        withdrawn=_str(data.get("withdrawn")),
        packages=packages,
        references=tuple(
            r["url"]
            for r in data.get("references") or []
            if isinstance(r, dict) and isinstance(r.get("url"), str)
        ),
        source=source,
        license=license,
    )
