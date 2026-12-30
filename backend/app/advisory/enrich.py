"""Exploit-likelihood enrichment from local files: FIRST EPSS scores and the CISA KEV catalog.

Both are plain files the operator downloads themselves; nothing here opens a network connection.
"""

from __future__ import annotations

import csv
import gzip
import json
import re
from dataclasses import replace
from pathlib import Path

from app.advisory.model import Advisory

_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")


class EnrichmentError(ValueError):
    """An EPSS or KEV file cannot be read."""


def load_epss(path: Path) -> dict[str, float]:
    """CVE id (upper-case) to EPSS score. Optional `#model_version...` first line, `.gz` allowed."""
    try:
        opener = gzip.open if path.suffix == ".gz" else open
        with opener(path, "rt", encoding="utf-8", newline="") as handle:  # type: ignore[operator]
            lines = [ln for ln in handle if ln.strip() and not ln.startswith("#")]
    except (OSError, UnicodeDecodeError, EOFError) as exc:
        raise EnrichmentError(f"cannot read the epss file {path.name}: {exc}") from exc
    scores: dict[str, float] = {}
    for row in csv.reader(lines):
        if len(row) < 2 or row[0].strip().lower() == "cve":
            continue
        cve = row[0].strip().upper()
        try:
            score = float(row[1])
        except ValueError:
            continue
        if _CVE.match(cve) and 0.0 <= score <= 1.0:
            scores[cve] = score
    return scores


def load_kev(path: Path) -> set[str]:
    """CVE ids (upper-case) from the CISA Known Exploited Vulnerabilities JSON."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        entries = doc["vulnerabilities"]
        return {
            e["cveID"].strip().upper()
            for e in entries
            if isinstance(e, dict) and isinstance(e.get("cveID"), str)
        }
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise EnrichmentError(f"cannot read the kev file {path.name}: {exc}") from exc


def apply_enrichment(adv: Advisory, epss: dict[str, float], kev: set[str]) -> Advisory:
    """Highest EPSS score among the advisory's CVE ids, and whether any of them is in KEV."""
    ids = {i.upper() for i in (adv.id, *adv.aliases)}
    scores = [epss[i] for i in ids if i in epss]
    return replace(adv, epss=max(scores) if scores else None, kev=bool(ids & kev))
