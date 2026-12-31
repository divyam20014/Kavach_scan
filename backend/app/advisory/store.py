"""Install, report on and query the active advisory snapshot. Everything is local files.

Layout under the data directory:  advisory/active/ (the snapshot in use), advisory/staging-*
(an install in progress, always cleaned up) and advisory/trusted_keys.txt (publisher keys).
A failed install never changes `active/`.
"""

from __future__ import annotations

import functools
import os
import re
import shutil
import stat
import threading
import uuid
import zipfile
import zlib
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

from starlette.concurrency import run_in_threadpool

from app.advisory.cvss import advisory_severity
from app.advisory.model import Advisory
from app.advisory.signing import KEY_ID, load_trusted_keys, verify_snapshot
from app.advisory.snapshot import SnapshotError, SnapshotReader, read_manifest
from app.advisory.versions import VersionError, compare, is_affected

MAX_SNAPSHOT_BYTES = 4 * 1024**3
MAX_ENTRIES = 100_000
MAX_MANIFEST_BYTES = 64 * 1024**2
MAX_SIGNATURE_BYTES = 4096
_METADATA = {"manifest.json", "manifest.sig", "manifest.keyid"}
_ALLOWED = re.compile(
    r"^(manifest\.json|manifest\.sig|manifest\.keyid|shards/[a-z0-9._]+/[0-9a-f]{2}\.jsonl)$"
)
_DRIVE = re.compile(r"^[A-Za-z]:")
_CHUNK = 1024 * 1024


@dataclass(frozen=True)
class AdvisoryMatch:
    advisory_id: str
    aliases: tuple[str, ...]
    summary: str
    severity: str
    cvss: str
    fixed_versions: tuple[str, ...]
    epss: float | None
    kev: bool
    source: str
    license: str
    cwe: tuple[str, ...] = ()


@dataclass(frozen=True)
class LookupResult:
    matches: list[AdvisoryMatch] | None  # None: no snapshot could be read
    unknown: int  # advisories for the package that could not be compared with the version


@dataclass(frozen=True)
class SnapshotStatus:
    installed: bool
    snapshot_version: str = ""
    built_at: str = ""
    key_id: str = ""
    counts: dict[str, int] | None = None
    licenses: tuple[str, ...] = ()
    age_days: int | None = None
    stale: bool = False


def _unsafe(name: str) -> bool:
    if not name or "\\" in name or name.startswith("/") or _DRIVE.match(name):
        return True
    return ".." in PurePosixPath(name).parts or "\x00" in name


def _copy(zf: zipfile.ZipFile, info: zipfile.ZipInfo, target: Path, limit: int) -> None:
    if info.file_size > limit:
        raise SnapshotError(f"{info.filename!r}: size {info.file_size} exceeds the {limit} limit")
    target.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with zf.open(info) as src, target.open("wb") as out:
        while chunk := src.read(_CHUNK):
            written += len(chunk)
            if written > info.file_size or written > limit:
                raise SnapshotError(f"{info.filename!r} is larger than its header says")
            out.write(chunk)


def _extract(archive: Path, dest: Path, trusted: dict[str, bytes]) -> None:
    """Unpack `archive` into `dest`, checking the signature BEFORE any shard is extracted."""
    try:
        _extract_checked(archive, dest, trusted)
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, zlib.error, EOFError) as exc:
        raise SnapshotError(f"the snapshot archive is damaged or unsupported ({exc})") from exc
    except OSError as exc:
        raise SnapshotError(f"the snapshot cannot be written to disk: {exc}") from exc


def _extract_checked(archive: Path, dest: Path, trusted: dict[str, bytes]) -> None:
    if archive.stat().st_size > MAX_SNAPSHOT_BYTES:
        raise SnapshotError(f"archive size exceeds the {MAX_SNAPSHOT_BYTES} byte limit")
    try:
        zf = zipfile.ZipFile(archive)
    except zipfile.BadZipFile:
        raise SnapshotError("the file is not a valid zip archive") from None
    with zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        if len(infos) > MAX_ENTRIES:
            raise SnapshotError(f"the archive holds more than {MAX_ENTRIES} files")
        for info in infos:
            if _unsafe(info.filename):
                raise SnapshotError(f"unsafe path {info.filename!r} in the archive")
            if stat.S_ISLNK(info.external_attr >> 16):
                raise SnapshotError(f"{info.filename!r} is a link; links are not allowed")
            if info.flag_bits & 0x1:
                raise SnapshotError(f"{info.filename!r} is encrypted; encryption is not supported")
        if sum(i.file_size for i in infos) > MAX_SNAPSHOT_BYTES:
            raise SnapshotError(f"expanded snapshot size exceeds the {MAX_SNAPSHOT_BYTES} limit")
        names = [i.filename for i in infos]
        prefix = ""
        if "manifest.json" not in names:
            nested = [n for n in names if n.endswith("/manifest.json") and n.count("/") == 1]
            if len(nested) == 1:
                prefix = nested[0][: -len("manifest.json")]
        wanted: dict[str, zipfile.ZipInfo] = {}
        for info in infos:
            rel = (
                info.filename[len(prefix) :] if info.filename.startswith(prefix) else info.filename
            )
            if not _ALLOWED.match(rel):
                raise SnapshotError(f"unexpected file {info.filename!r} in the snapshot archive")
            wanted[rel] = info
        if "manifest.json" not in wanted:
            raise SnapshotError("the archive has no manifest.json")
        for rel in sorted(_METADATA & wanted.keys()):
            cap = MAX_MANIFEST_BYTES if rel == "manifest.json" else MAX_SIGNATURE_BYTES
            _copy(zf, wanted[rel], dest / rel, cap)
        verify_snapshot(dest, trusted)  # nothing else is read until the signature holds
        listed = read_manifest(dest).shards
        for rel, info in wanted.items():
            if rel not in _METADATA:
                if rel not in listed:
                    raise SnapshotError(
                        f"unexpected file {info.filename!r}: it is not listed in the manifest"
                    )
                _copy(zf, info, dest / rel, MAX_SNAPSHOT_BYTES)


_GUARD = threading.Lock()
_LOCKS: dict[Path, threading.RLock] = {}  # type: ignore[valid-type]
_LIVE: set[Path] = set()  # staging folders and uploads that belong to a running install


def _lock_for(root: Path) -> threading.RLock:  # type: ignore[valid-type]
    with _GUARD:
        return _LOCKS.setdefault(root, threading.RLock())


class AdvisoryStore:
    def __init__(self, data_dir: Path, stale_after_days: int = 30) -> None:
        self._root = data_dir / "advisory"
        self._active = self._root / "active"
        self._stale_after_days = stale_after_days
        self._reader: SnapshotReader | None = None
        self._stamp: tuple[int, int] = (0, 0)
        self.last_unknown = 0

    @property
    def trusted_keys_path(self) -> Path:
        return self._root / "trusted_keys.txt"

    async def install_upload(
        self, read: Callable[[int], Awaitable[bytes]], trusted_keys: Path
    ) -> SnapshotStatus:
        """Spool an uploaded archive (read in chunks, size-capped) to disk and install it."""
        self._root.mkdir(parents=True, exist_ok=True)
        upload = self._root / f"upload-{uuid.uuid4().hex[:12]}.zip"
        _LIVE.add(upload)
        try:
            size = 0
            with upload.open("wb") as out:
                while chunk := await read(_CHUNK):
                    size += len(chunk)
                    if size > MAX_SNAPSHOT_BYTES:
                        raise SnapshotError(
                            f"archive size exceeds the {MAX_SNAPSHOT_BYTES} byte limit"
                        )
                    out.write(chunk)
            return await run_in_threadpool(self.install, upload, trusted_keys)
        finally:
            upload.unlink(missing_ok=True)
            _LIVE.discard(upload)

    def install(self, archive: Path, trusted_keys: Path) -> SnapshotStatus:
        if not trusted_keys.is_file():
            raise SnapshotError(
                "no trusted keys are configured: put the base64 public key of the snapshot "
                f"publisher, one per line, in {trusted_keys}"
            )
        trusted = load_trusted_keys(trusted_keys)
        if not trusted:
            raise SnapshotError(f"the trusted keys file {trusted_keys.name} holds no keys")
        self._root.mkdir(parents=True, exist_ok=True)
        with self._lock:
            self._recover()
            self._sweep()
            staging = self._root / f"staging-{uuid.uuid4().hex[:12]}"
            _LIVE.add(staging)
            try:
                staging.mkdir()
                _extract(archive, staging, trusted)
                SnapshotReader(staging).verify_all()
                self._swap(staging)
            except BaseException:
                shutil.rmtree(staging, ignore_errors=True)
                raise
            finally:
                _LIVE.discard(staging)
            return self.status()

    @property
    def _lock(self) -> threading.RLock:  # type: ignore[valid-type]
        return _lock_for(self._root)

    def _recover(self) -> None:
        """A crash between the two renames of a swap leaves the good snapshot in `previous/`."""
        previous = self._root / "previous"
        with self._lock:
            if previous.is_dir() and not self._active.exists():
                os.replace(previous, self._active)

    def _sweep(self) -> None:
        """Remove staging folders and uploads that no running install owns (a crash left them)."""
        for path in [*self._root.glob("staging-*"), *self._root.glob("upload-*")]:
            if path not in _LIVE:
                if path.is_dir():
                    shutil.rmtree(path, ignore_errors=True)
                else:
                    path.unlink(missing_ok=True)

    def _swap(self, staging: Path) -> None:
        previous = self._root / "previous"
        shutil.rmtree(previous, ignore_errors=True)
        if self._active.exists():
            os.replace(self._active, previous)
        try:
            os.replace(staging, self._active)
        except OSError:
            if previous.exists():
                os.replace(previous, self._active)
            raise
        shutil.rmtree(previous, ignore_errors=True)

    def remove(self) -> None:
        with self._lock:
            shutil.rmtree(self._active, ignore_errors=True)
            shutil.rmtree(self._root / "previous", ignore_errors=True)
        self._reader = None

    def status(self) -> SnapshotStatus:
        if not self._active.exists():
            self._recover()
        try:
            manifest = read_manifest(self._active)
        except SnapshotError:
            return SnapshotStatus(installed=False, counts={})
        try:
            signer = (self._active / KEY_ID).read_text(encoding="ascii").strip()
        except OSError:
            signer = ""
        built = datetime.fromisoformat(manifest.meta.built_at.replace("Z", "+00:00"))
        if built.tzinfo is None:  # a date without a zone is read as UTC
            built = built.replace(tzinfo=UTC)
        age = max(0, (datetime.now(UTC) - built).days)
        return SnapshotStatus(
            installed=True,
            snapshot_version=manifest.meta.snapshot_version,
            built_at=manifest.meta.built_at,
            key_id=signer,
            counts=dict(manifest.counts),
            licenses=manifest.meta.licenses,
            age_days=age,
            stale=age > self._stale_after_days,
        )

    def verify(self) -> None:
        """Re-check every shard of the installed snapshot against its manifest; raises
        SnapshotError when one was altered or is unreadable."""
        reader = self._get_reader()
        if reader is None:
            raise SnapshotError("no usable snapshot is installed")
        reader.verify_all()

    def _get_reader(self) -> SnapshotReader | None:
        """The reader for the snapshot on disk now: reinstalls and removals by any store
        instance are noticed through the manifest file's identity."""
        if not self._active.exists():
            self._recover()
        try:
            info = (self._active / "manifest.json").stat()
        except OSError:
            self._reader = None
            return None
        stamp = (info.st_mtime_ns, info.st_size)
        if self._reader is None or self._stamp != stamp:
            try:
                self._reader = SnapshotReader(self._active)
            except SnapshotError:
                self._reader = None
                return None
            self._stamp = stamp
        return self._reader

    def lookup(self, ecosystem: str, name: str, version: str) -> list[AdvisoryMatch] | None:
        """Advisories affecting this exact version; `None` when no snapshot is installed.

        Kept for single-threaded callers: the number of advisories that could not be compared is
        left in `last_unknown`. Concurrent callers must use `lookup_checked`, which returns it.
        """
        result = self.lookup_checked(ecosystem, name, version)
        self.last_unknown = result.unknown
        return result.matches

    def lookup_checked(self, ecosystem: str, name: str, version: str) -> LookupResult:
        """Like `lookup`, but the "could not compare" count travels with the result.

        An advisory whose ranges cannot be compared with the version is not reported as a match;
        it is counted in `unknown` so a caller can say "could not tell" instead of "clean".
        """
        reader = self._get_reader()
        if reader is None:
            return LookupResult(None, 0)
        unknown_count = 0
        matches: list[AdvisoryMatch] = []
        for adv in reader.lookup(ecosystem, name):
            hit, unknown, fixed = False, False, []
            for package in adv.packages:
                verdict = is_affected(ecosystem, version, package.ranges, package.versions)
                if verdict is None:
                    unknown = True
                elif verdict:
                    hit = True
                    for rng in package.ranges:
                        if is_affected(ecosystem, version, [rng], ()) is True:
                            fix = _next_fix(
                                ecosystem,
                                version,
                                [e.value for e in rng.events if e.kind == "fixed"],
                            )
                            if fix and fix not in fixed:
                                fixed.append(fix)
            if hit:
                matches.append(_match(adv, tuple(fixed)))
            elif unknown:
                unknown_count += 1
        return LookupResult(matches, unknown_count)


def _next_fix(ecosystem: str, version: str, fixes: list[str]) -> str | None:
    """The lowest fixed version above `version`, i.e. the fix of the interval it sits in."""
    try:
        above = [f for f in fixes if compare(ecosystem, f, version) > 0]
        return min(
            above, key=functools.cmp_to_key(lambda a, b: compare(ecosystem, a, b)), default=None
        )
    except VersionError:
        return None


def _match(adv: Advisory, fixed: tuple[str, ...]) -> AdvisoryMatch:
    return AdvisoryMatch(
        advisory_id=adv.id,
        aliases=adv.aliases,
        summary=adv.summary,
        severity=advisory_severity(adv),
        cvss=adv.cvss,
        cwe=adv.cwe,
        fixed_versions=fixed,
        epss=adv.epss,
        kev=adv.kev,
        source=adv.source,
        license=adv.license,
    )
