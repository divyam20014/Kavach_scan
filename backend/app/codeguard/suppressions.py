"""Repository suppression file: accepted findings, each with a reason, an owner and an optional expiry.

`.codeguard-suppressions.json` at the scan root:

    {"suppressions": [
      {"fingerprint": "69b8596baf487d2f", "reason": "Tenant scoping is in the service layer and Postgres RLS", "owner": "abhay",
       "expires": "2027-06-30"},
      {"rule_id": "CG-AUTHZ-002", "paths": ["backend/app/api/*.py"], "reason": "Guarded by require_permission", "owner": "abhay"}
    ]}

An entry matches by `fingerprint` (full or a prefix of at least 12 hex characters) or by `rule_id` plus `paths` (glob patterns).
A blanket entry without either is refused, as is one without a reason. An expired entry is not honoured, so a suppression
cannot silently outlive the decision behind it. Suppressed findings are not deleted: the report lists each with its reason.
Nothing in this file is executed; it is parsed as data only."""

from __future__ import annotations

import fnmatch
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from app.codeguard.correlate import Suppressed
from app.codeguard.model import EngineFinding

FILE_NAME = ".codeguard-suppressions.json"
MAX_BYTES = 512_000
MIN_FP_PREFIX = 12


@dataclass
class Entry:
    reason: str
    owner: str = ""
    fingerprint: str = ""
    rule_id: str = ""
    paths: tuple[str, ...] = ()
    expires: date | None = None
    used: int = 0

    def matches(self, f: EngineFinding) -> bool:
        if self.fingerprint:
            return f.fingerprint.startswith(self.fingerprint)
        return f.rule_id == self.rule_id and any(fnmatch.fnmatchcase(f.path, p) for p in self.paths)

    def label(self) -> str:
        return f"fingerprint {self.fingerprint}" if self.fingerprint else f"{self.rule_id} {', '.join(self.paths)}"


@dataclass
class Loaded:
    entries: list[Entry] = field(default_factory=list)
    keep: list[Entry] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def load(root: Path, today: date | None = None) -> Loaded:
    out = Loaded()
    path = root / FILE_NAME
    if not path.is_file():
        return out
    today = today or date.today()
    try:
        if path.stat().st_size > MAX_BYTES:
            out.warnings.append(f"{FILE_NAME}: larger than {MAX_BYTES} bytes; no suppressions applied")
            return out
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        out.warnings.append(f"{FILE_NAME}: unreadable ({exc.__class__.__name__}); no suppressions applied")
        return out
    if isinstance(doc, dict):
        _load_keep(doc.get("triage_keep"), out)
    items = doc.get("suppressions") if isinstance(doc, dict) else None
    if not isinstance(items, list):
        if isinstance(doc, dict) and "suppressions" not in doc and "triage_keep" in doc:
            return out
        out.warnings.append(f"{FILE_NAME}: expected an object with a 'suppressions' list; no suppressions applied")
        return out
    for i, raw in enumerate(items, start=1):
        where = f"{FILE_NAME} entry {i}"
        if not isinstance(raw, dict):
            out.warnings.append(f"{where}: not an object; ignored")
            continue
        reason = str(raw.get("reason") or "").strip()
        fp = str(raw.get("fingerprint") or "").strip().lower()
        rule = str(raw.get("rule_id") or "").strip()
        paths = raw.get("paths")
        pats = tuple(str(p) for p in paths) if isinstance(paths, list) else ()
        if not reason:
            out.warnings.append(f"{where}: a reason is required; ignored")
            continue
        if fp:
            if len(fp) < MIN_FP_PREFIX or any(c not in "0123456789abcdef" for c in fp):
                out.warnings.append(f"{where}: fingerprint must be at least {MIN_FP_PREFIX} hex characters; ignored")
                continue
        elif not (rule and pats and all(p.strip() and p.strip() not in ("*", "**") for p in pats)):
            out.warnings.append(f"{where}: needs a fingerprint, or a rule_id with specific paths (no blanket suppressions); ignored")
            continue
        expires: date | None = None
        if raw.get("expires"):
            try:
                expires = date.fromisoformat(str(raw["expires"]))
            except ValueError:
                out.warnings.append(f"{where}: 'expires' must be YYYY-MM-DD; ignored")
                continue
            if expires < today:
                out.warnings.append(f"{where}: expired on {expires}; not honoured, review and renew or remove it")
                continue
        out.entries.append(Entry(reason, str(raw.get("owner") or "").strip(), fp, rule, pats, expires))
    return out


def _load_keep(items: object, out: Loaded) -> None:
    """`triage_keep`: findings that automatic triage must not hide. A reason is optional."""
    if items is None:
        return
    if not isinstance(items, list):
        out.warnings.append(f"{FILE_NAME}: 'triage_keep' must be a list; ignored")
        return
    for i, raw in enumerate(items, start=1):
        where = f"{FILE_NAME} triage_keep entry {i}"
        if not isinstance(raw, dict):
            out.warnings.append(f"{where}: not an object; ignored")
            continue
        fp = str(raw.get("fingerprint") or "").strip().lower()
        rule = str(raw.get("rule_id") or "").strip()
        paths = raw.get("paths")
        pats = tuple(str(p) for p in paths) if isinstance(paths, list) else ()
        if fp:
            if len(fp) < MIN_FP_PREFIX or any(c not in "0123456789abcdef" for c in fp):
                out.warnings.append(f"{where}: fingerprint must be at least {MIN_FP_PREFIX} hex characters; ignored")
                continue
        elif not (rule and pats and all(p.strip() and p.strip() not in ("*", "**") for p in pats)):
            out.warnings.append(f"{where}: needs a fingerprint, or a rule_id with specific paths; ignored")
            continue
        out.keep.append(Entry(str(raw.get("reason") or "").strip(), str(raw.get("owner") or "").strip(), fp, rule, pats))


def keeper(loaded: Loaded) -> Callable[[EngineFinding], bool]:
    """True for a finding that a `triage_keep` entry names (counts the use of the entry)."""

    def keep(f: EngineFinding) -> bool:
        hit = next((e for e in loaded.keep if e.matches(f)), None)
        if hit is None:
            return False
        hit.used += 1
        return True

    return keep


def stale_keep(loaded: Loaded) -> list[str]:
    return [f"{FILE_NAME}: triage_keep {e.label()} matched no finding; remove it if the code changed" for e in loaded.keep if not e.used]


def apply(findings: list[EngineFinding], loaded: Loaded) -> tuple[list[EngineFinding], list[Suppressed], list[str]]:
    """Split findings into kept and suppressed; report entries that matched nothing (stale)."""
    kept: list[EngineFinding] = []
    supp: list[Suppressed] = []
    for f in findings:
        hit = next((e for e in loaded.entries if e.matches(f)), None)
        if hit is None:
            kept.append(f)
            continue
        hit.used += 1
        who = f" (owner: {hit.owner})" if hit.owner else ""
        supp.append(Suppressed(f.rule_id, f.path, f.line, f"{hit.reason}{who} [suppression file]"))
    stale = [f"{FILE_NAME}: {e.label()} matched no finding; remove it if the code changed" for e in loaded.entries if not e.used]
    return kept, supp, stale
