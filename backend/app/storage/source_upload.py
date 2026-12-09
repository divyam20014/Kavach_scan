"""Safe extraction of an uploaded source archive into a project's `sources/` directory.

Accepted formats: ZIP, tar, tar.gz, tar.bz2 and tar.xz (recognised by content, not file name).

The archive is untrusted. Nothing in it is ever executed, imported or installed; files are only
written as inert data that the scan engines later read.

Whole-archive rejections (hostile or broken input; nothing is kept):
  * not a ZIP or tar archive, corrupt, or larger than MAX_ARCHIVE_BYTES
  * more than MAX_ENTRIES entries, or more than MAX_EXTRACTED_BYTES actually decompressed
  * an absolute, drive-qualified, NUL-bearing or `..` path
  * a symlink, hard link or any other special file entry
  * two entries that collide after case folding (they would overwrite each other on Windows)

Per-entry skips (recorded, never silent): a file larger than MAX_FILE_BYTES, an entry whose path
would be too long or has a name Windows cannot create. Those are reported on the upload record
and in the scan, so the operator knows which files were not analysed.

Sizes are enforced on the bytes actually produced by decompression, not on the sizes in the
archive headers, which an attacker controls.
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import re
import shutil
import stat
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from zlib import error as zlib_error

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


def check_relative_source_path(name: str) -> str:
    """Validate a tree-relative path from an untrusted backup; returns it in `a/b/c` form.

    Raises SourceArchiveError for anything an upload would have rejected or skipped."""
    parts = _parts(name)
    if _unsupported_name(parts):
        raise SourceArchiveError(f"uploaded source path cannot be restored: {name[:80]!r}")
    return "/".join(parts)


class _BoundedReader(io.RawIOBase):
    """Decompressed byte stream that refuses to produce more than MAX_EXTRACTED_BYTES in total,
    counting every byte, including the ones a tar reader skips over."""

    def __init__(self, inner: io.BufferedIOBase | gzip.GzipFile | bz2.BZ2File | lzma.LZMAFile):
        self._inner = inner
        self._total = 0

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: bytearray | memoryview) -> int:  # type: ignore[override]
        data = self._inner.read(len(buffer))
        self._total += len(data)
        if self._total > MAX_EXTRACTED_BYTES:
            raise SourceArchiveError(
                f"archive expands beyond {MAX_EXTRACTED_BYTES // (1024 * 1024)} MB"
            )
        buffer[: len(data)] = data
        return len(data)


def _open_decompressed(raw: bytes) -> _BoundedReader | None:
    """A bounded stream of the (decompressed) tar bytes, or None when `raw` is not a tar family."""
    source = io.BytesIO(raw)
    if raw[:2] == bytes([0x1F, 0x8B]):
        return _BoundedReader(gzip.GzipFile(fileobj=source))
    if raw[:3] == b"BZh":
        return _BoundedReader(bz2.BZ2File(source))
    if raw[:6] == bytes([0xFD]) + b"7zXZ" + bytes([0]):
        return _BoundedReader(lzma.LZMAFile(source))
    if raw[257:262] == b"ustar":
        return _BoundedReader(source)
    return None


def _unwrap_single_directory(dest: Path) -> None:
    """GitHub-style archives wrap everything in one directory; lift its contents up."""
    children = list(dest.iterdir())
    if len(children) != 1 or not children[0].is_dir():
        return
    holder = dest.with_name(dest.name + ".unwrap")
    children[0].rename(holder)
    for item in list(holder.iterdir()):
        shutil.move(str(item), str(dest / item.name))
    holder.rmdir()


def _extract_tar(stream: _BoundedReader, dest: Path) -> ExtractResult:
    result = ExtractResult()
    root = dest.resolve()
    seen: set[str] = set()
    names = 0
    try:
        tf = tarfile.open(fileobj=stream, mode="r|")  # noqa: SIM115 - closed in `finally`
    except (tarfile.TarError, OSError, EOFError, lzma.LZMAError, zlib_error) as exc:
        raise SourceArchiveError(f"malformed tar archive: {exc}") from exc
    try:
        for member in tf:
            names += 1
            if names > MAX_ENTRIES:
                raise SourceArchiveError(f"archive has more than {MAX_ENTRIES} entries")
            if member.isdir():
                _parts(member.name)  # a hostile directory name still rejects the archive
                continue
            if not member.isreg():
                raise SourceArchiveError(
                    f"archive entries must be regular files: {member.name[:80]!r}"
                )
            parts = _parts(member.name)
            key = "/".join(parts).casefold()
            if key in seen:
                raise SourceArchiveError(
                    f"archive has duplicate or case-colliding entries: {member.name[:80]!r}"
                )
            seen.add(key)
            shown = "/".join(parts)
            if member.size > MAX_FILE_BYTES:
                result.skip(shown, f"file larger than {MAX_FILE_BYTES // (1024 * 1024)} MB")
                continue
            why = _unsupported_name(parts)
            if why:
                result.skip(shown, why)
                continue
            target = root.joinpath(*parts)
            if not target.resolve().is_relative_to(root):
                raise SourceArchiveError(
                    f"archive entry escapes the extraction directory: {shown[:80]!r}"
                )
            src = tf.extractfile(member)
            if src is None:
                raise SourceArchiveError(f"archive member {shown[:80]!r} cannot be read")
            target.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            with src, open(target, "wb") as out:
                while chunk := src.read(_CHUNK):
                    written += len(chunk)
                    out.write(chunk)
            result.extracted_bytes += written
            result.file_count += 1
    except SourceArchiveError:
        raise
    except (tarfile.TarError, OSError, EOFError, lzma.LZMAError, zlib_error) as exc:
        raise SourceArchiveError(f"malformed or truncated tar archive: {exc}") from exc
    finally:
        tf.close()
    if result.file_count == 0:
        raise SourceArchiveError("archive contains no extractable files")
    _unwrap_single_directory(root)
    return result


def extract_source_archive(raw: bytes, dest: Path) -> ExtractResult:
    """Extract `raw` (ZIP or tar family) beneath `dest` (which must already exist and be empty)."""
    if len(raw) > MAX_ARCHIVE_BYTES:
        raise SourceArchiveError(
            f"archive exceeds the {MAX_ARCHIVE_BYTES // (1024 * 1024)} MB limit"
        )
    if raw[:4] != b"PK\x03\x04":
        stream = _open_decompressed(raw)
        if stream is None:
            raise SourceArchiveError("not a ZIP or tar archive")
        return _extract_tar(stream, dest)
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
