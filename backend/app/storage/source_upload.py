"""Safe extraction of an uploaded source ZIP into a project's `sources/` directory.

The archive is untrusted. Nothing in it is ever executed, imported or installed; files are only
written as inert data that the scan engines later read.

Whole-archive rejections (hostile or broken input; nothing is kept):
  * not a ZIP, corrupt, or larger than MAX_ARCHIVE_BYTES
  * more than MAX_ENTRIES entries, or more than MAX_EXTRACTED_BYTES actually decompressed
  * an absolute, drive-qualified, NUL-bearing or `..` path
  * a symlink or any other special file entry
  * two entries that collide after case folding (they would overwrite each other on Windows)

Per-entry skips (recorded, never silent): a file larger than MAX_FILE_BYTES, an entry whose path
would be too long or has a name Windows cannot create. Those are reported on the upload record
and in the scan, so the operator knows which files were not analysed.

Sizes are enforced on the bytes actually produced by decompression, not on the sizes in the
archive headers, which an attacker controls.
"""

from __future__ import annotations

import io
import re
import stat
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

MAX_ARCHIVE_BYTES = 100 * 1024 * 1024
MAX_ENTRIES = 20_000
MAX_EXTRACTED_BYTES = 400 * 1024 * 1024
MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_PATH_CHARS = 200  # within the tree; the data root prefix is added on top
_CHUNK = 1024 * 1024
_WINDOWS_RESERVED = re.compile(r"^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$", re.IGNORECASE)
_BAD_CHARS = re.compile(r'[<>:"|?*\x00-\x1f]')


class SourceArchiveError(ValueError):
    """The archive was rejected; nothing was kept."""


@dataclass
class ExtractResult:
    file_count: int = 0
    extracted_bytes: int = 0
    skipped: list[tuple[str, str]] = field(default_factory=list)
    skipped_total: int = 0

    def skip(self, name: str, reason: str) -> None:
        self.skipped_total += 1
        if len(self.skipped) < 50:
            self.skipped.append((name[:300], reason))


def _parts(name: str) -> list[str]:
    if "\x00" in name:
        raise SourceArchiveError("archive entry name contains a NUL byte")
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        raise SourceArchiveError(f"archive entry has an absolute path: {name[:80]!r}")
    parts = [p for p in normalized.split("/") if p]
    if not parts or ".." in parts or "." in parts:
        raise SourceArchiveError(f"archive entry has an unsafe path: {name[:80]!r}")
    return parts


def _unsupported_name(parts: list[str]) -> str | None:
    for p in parts:
        if _BAD_CHARS.search(p) or p.endswith((".", " ")) or _WINDOWS_RESERVED.match(p):
            return "name cannot be created on this operating system"
    if len("/".join(parts)) > MAX_PATH_CHARS:
        return "path too long"
    return None


def extract_source_archive(raw: bytes, dest: Path) -> ExtractResult:
    """Extract `raw` (a ZIP) beneath `dest` (which must already exist and be empty)."""
    if len(raw) > MAX_ARCHIVE_BYTES:
        raise SourceArchiveError(
            f"archive exceeds the {MAX_ARCHIVE_BYTES // (1024 * 1024)} MB limit"
        )
    if raw[:4] != b"PK\x03\x04":
        raise SourceArchiveError("not a ZIP archive")
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile as exc:
        raise SourceArchiveError(f"malformed ZIP archive: {exc}") from exc
    infos = [i for i in zf.infolist() if not i.filename.endswith("/")]
    if len(zf.infolist()) > MAX_ENTRIES:
        raise SourceArchiveError(f"archive has more than {MAX_ENTRIES} entries")

    entries: list[tuple[zipfile.ZipInfo, list[str]]] = []
    seen: set[str] = set()
    for info in infos:
        parts = _parts(info.filename)
        mode = info.external_attr >> 16
        kind = stat.S_IFMT(mode)
        if kind not in (0, stat.S_IFREG):
            raise SourceArchiveError(
                f"archive entries must be regular files: {info.filename[:80]!r}"
            )
        key = "/".join(parts).casefold()
        if key in seen:
            raise SourceArchiveError(
                f"archive has duplicate or case-colliding entries: {info.filename[:80]!r}"
            )
        seen.add(key)
        entries.append((info, parts))

    # GitHub-style archives wrap everything in one directory; drop it so paths read naturally.
    if entries and all(len(p) > 1 for _, p in entries) and len({p[0] for _, p in entries}) == 1:
        entries = [(i, p[1:]) for i, p in entries]

    result = ExtractResult()
    root = dest.resolve()
    for info, parts in entries:
        shown = "/".join(parts)
        if info.file_size > MAX_FILE_BYTES:
            result.skip(shown, f"file larger than {MAX_FILE_BYTES // (1024 * 1024)} MB")
            continue
        why = _unsupported_name(parts)
        if why:
            result.skip(shown, why)
            continue
        target = root.joinpath(*parts)
        if not target.resolve().is_relative_to(root):  # defence in depth; _parts already rejects ..
            raise SourceArchiveError(
                f"archive entry escapes the extraction directory: {shown[:80]!r}"
            )
        target.parent.mkdir(parents=True, exist_ok=True)
        written = 0
        try:
            with zf.open(info) as src, open(target, "wb") as out:
                while True:
                    chunk = src.read(_CHUNK)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > MAX_FILE_BYTES:
                        break
                    if result.extracted_bytes + written > MAX_EXTRACTED_BYTES:
                        raise SourceArchiveError(
                            f"archive expands beyond {MAX_EXTRACTED_BYTES // (1024 * 1024)} MB"
                        )
                    out.write(chunk)
        except zipfile.BadZipFile as exc:
            raise SourceArchiveError(f"archive member {shown[:80]!r} is corrupt: {exc}") from exc
        if written > MAX_FILE_BYTES:  # header understated the size: drop the partial file
            target.unlink()
            result.skip(shown, f"file larger than {MAX_FILE_BYTES // (1024 * 1024)} MB")
            continue
        result.extracted_bytes += written
        result.file_count += 1
    if result.file_count == 0:
        raise SourceArchiveError("archive contains no extractable files")
    return result
