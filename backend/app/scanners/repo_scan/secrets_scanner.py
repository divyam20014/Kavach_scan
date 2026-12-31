"""Pure-Python secret scanner (replaces Gitleaks): walks a repository's working tree and
matches each text file's lines against `secrets_rules.RULES`. No subprocess, no external
binary, no network access.

Safety properties mirrored from the adapter this replaces (`gitleaks_adapter.py`):
- the matched secret value is never stored or returned, only a short redacted excerpt
  (first/last few characters) -- `SecretFinding` has no field for the raw match at all;
- a file that cannot be read/decoded degrades to a warning, never a silent "no findings";
- severity is always `HIGH`, confidence always `POTENTIAL` -- a pattern match proves a
  secret-shaped string was found, not that the credential is live or was ever exploited.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from app.models.common import Confidence, Severity
from app.scanners.repo_scan.secrets_rules import CATALOG_VERSION, REPORTED_AS
from app.secretscan.detect import scan_text
from app.secretscan.ignore import IgnoreSet, inline_allowed

MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_FILES = 20_000
MAX_LINE_CHARS = 4000
MAX_FINDINGS = 5_000

SKIP_DIR_NAMES = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".idea",
        ".vscode",
    }
)
#: extensions that are never worth reading at all (binary/media/compiled); anything else
#: is still checked for a NUL byte in its first chunk before being treated as text.
SKIP_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".ico",
        ".bmp",
        ".webp",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".7z",
        ".whl",
        ".so",
        ".dll",
        ".dylib",
        ".pyc",
        ".pyo",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".mp3",
        ".mp4",
        ".mov",
        ".avi",
        ".exe",
        ".bin",
        ".class",
        ".jar",
        ".o",
        ".a",
        ".lock",
    }
)


class SecretScanError(ValueError):
    """The repository could not be walked at all; nothing may be claimed from this scan."""


@dataclass(frozen=True)
class SecretFinding:
    rule_id: str
    description: str
    path: str
    start_line: int
    end_line: int
    redacted_excerpt: str = ""
    tags: tuple[str, ...] = field(default_factory=tuple)
    #: the rule's own severity name; a test or documentation path lowers it
    severity_name: str = "high"

    @property
    def severity(self) -> Severity:
        return {"low": Severity.LOW, "medium": Severity.MEDIUM}.get(
            self.severity_name, Severity.HIGH
        )

    @property
    def confidence(self) -> Confidence:
        return Confidence.POTENTIAL

    @property
    def fingerprint_key(self) -> str:
        return f"{self.rule_id}|{self.path}|{self.start_line}"


def _redact(value: str) -> str:
    """No character of the value: a password of nine characters must not leak eight of them."""
    return f"[REDACTED, {len(value)} characters]"


def _iter_files(repo_path: Path, max_files: int) -> Iterator[Path]:
    count = 0
    for dirpath, dirnames, filenames in os.walk(repo_path):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIR_NAMES]
        for name in sorted(filenames):
            if count >= max_files:
                return
            path = Path(dirpath) / name
            if path.suffix.lower() in SKIP_EXTENSIONS:
                continue
            count += 1
            yield path


def scan(
    repo_path: Path,
    *,
    max_file_bytes: int = MAX_FILE_BYTES,
    max_files: int = MAX_FILES,
    checkpoint: Callable[[], None] | None = None,
) -> tuple[list[SecretFinding], list[str]]:
    """Scan every text file under `repo_path`. Returns (findings, warnings) -- never
    raises for an individual unreadable file (that becomes a warning instead)."""
    if not repo_path.is_dir():
        raise SecretScanError(f"{repo_path} is not a directory")
    findings: list[SecretFinding] = []
    warnings: list[str] = []
    scanned = 0
    ignored = 0
    long_lines = 0
    decode_skipped = 0
    decode_files = 0
    ignore = IgnoreSet.load(repo_path)
    warnings.extend(f"ignore file: {p}" for p in ignore.problems)
    truncated_files = False
    for path in _iter_files(repo_path, max_files):
        if checkpoint is not None:
            checkpoint()
        scanned += 1
        try:
            rel = str(path.relative_to(repo_path))
        except ValueError:
            continue
        try:
            size = path.stat().st_size
        except OSError as exc:
            warnings.append(f"{rel}: could not stat ({exc})")
            continue
        if size > max_file_bytes:
            warnings.append(f"{rel}: skipped (larger than {max_file_bytes} bytes)")
            continue
        try:
            data = path.read_bytes()
        except OSError as exc:
            warnings.append(f"{rel}: could not read ({exc})")
            continue
        utf16 = data[:2] in (b"\xff\xfe", b"\xfe\xff")
        if not utf16 and b"\x00" in data[:8192]:
            continue  # binary content: no readable secret text to match, skip silently
        text = data.decode("utf-16" if utf16 else "utf-8", "replace")
        outcome = scan_text(rel.replace("\\", "/"), text, max_line_chars=MAX_LINE_CHARS)
        long_lines += outcome.skipped_long_lines
        decode_skipped += outcome.decode_skipped
        decode_files += int(outcome.decode_budget_exhausted)
        seen_keys: set[tuple[str, int]] = set()
        lines = text.split("\n")
        for hit in outcome.hits:
            if len(findings) >= MAX_FINDINGS:
                warnings.append(f"finding limit ({MAX_FINDINGS}) reached; scan stopped early")
                return findings, warnings
            source = lines[hit.line - 1] if hit.line <= len(lines) else ""
            if inline_allowed(source) or ignore.suppresses(
                rel,
                hit.rule_id,
                hit.line,
                legacy_id=hit.legacy_id,
                aliases=(REPORTED_AS.get(hit.rule_id, ""),),
            ):
                ignored += 1
                continue
            reported_id = REPORTED_AS.get(hit.rule_id, hit.rule_id)
            if (reported_id, hit.line) in seen_keys:
                continue  # two shared rules, one reported name: one credential on this line
            seen_keys.add((reported_id, hit.line))
            findings.append(
                SecretFinding(
                    rule_id=reported_id,
                    description=hit.description,
                    path=rel,
                    start_line=hit.line,
                    end_line=hit.line,
                    redacted_excerpt=_redact(hit.value),
                    severity_name=hit.severity,
                )
            )
    if ignored:
        warnings.append(f"{ignored} secret finding(s) suppressed by an ignore file or allow marker")
    if decode_skipped or decode_files:
        warnings.append(
            f"encoded text was only partly examined: {decode_skipped} run(s) or line(s) skipped, "
            f"{decode_files} file(s) over the decoding budget"
        )
    if long_lines:
        warnings.append(f"{long_lines} line(s) over {MAX_LINE_CHARS} characters were not scanned")
    if scanned >= max_files:
        truncated_files = True
    if truncated_files:
        warnings.append(f"file budget ({max_files}) reached; remaining files were not scanned")
    return findings, warnings


__all__ = ["CATALOG_VERSION", "SecretFinding", "SecretScanError", "scan"]
