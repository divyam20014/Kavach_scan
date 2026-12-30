"""Build a signed advisory snapshot from OSV dumps you downloaded yourself. Fully offline.

    python -I scripts/advisory_build.py keygen --out release
    python -I scripts/advisory_build.py --osv D:/osv/PyPI.zip --osv D:/osv/npm.zip \\
        --epss D:/epss_scores-current.csv.gz --kev D:/known_exploited_vulnerabilities.json \\
        --version 2026.12.30 --license CC-BY-4.0 --key release.private --out D:/snapshots/2026.12.30

Where the public data comes from (download by hand, this script never does):
    OSV     https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/all.zip
    EPSS    https://epss.cyentia.com/epss_scores-current.csv.gz
    KEV     https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

Exit status: 0 on success, 2 for a usage error or nothing to build.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import os
import sys
import zipfile
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

_BACKEND = str(Path(__file__).resolve().parents[1])
if _BACKEND not in sys.path:  # `python -I` drops the script directory
    sys.path.insert(0, _BACKEND)

from app.advisory.enrich import EnrichmentError, apply_enrichment, load_epss, load_kev  # noqa: E402
from app.advisory.osv import AdvisoryParseError, parse_osv  # noqa: E402
from app.advisory.signing import generate_keypair, sign_manifest  # noqa: E402
from app.advisory.snapshot import SnapshotMeta, SnapshotWriter  # noqa: E402

MAX_MEMBER_BYTES = 16 * 1024 * 1024  # one OSV advisory is a few KB; bigger is a bad or hostile file


def _fail(message: str) -> int:
    print(f"advisory_build: {message}", file=sys.stderr)
    return 2


def _read_inputs(path: Path) -> Iterator[tuple[str, bytes | None]]:
    """`(name, bytes)` for each `.json` advisory; bytes is `None` when the entry is too large."""
    if path.is_dir():
        for f in sorted(path.rglob("*.json")):
            yield str(f), (f.read_bytes() if f.stat().st_size <= MAX_MEMBER_BYTES else None)
    elif zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:  # members are read in memory, never extracted to disk
            for info in sorted(zf.infolist(), key=lambda i: i.filename):
                if info.filename.endswith(".json") and not info.is_dir():
                    yield (
                        info.filename,
                        (zf.read(info) if info.file_size <= MAX_MEMBER_BYTES else None),
                    )
    else:
        raise ValueError(f"{path} is neither a directory nor a .zip file")


def _keygen(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="advisory_build keygen")
    parser.add_argument(
        "--out", required=True, help="path prefix; writes PREFIX.private and PREFIX.public"
    )
    args = parser.parse_args(argv)
    private_path, public_path = Path(f"{args.out}.private"), Path(f"{args.out}.public")
    if private_path.exists() or public_path.exists():
        return _fail(f"{private_path} or {public_path} already exists; refusing to overwrite a key")
    private, public = generate_keypair()
    private_path.write_text(base64.b64encode(private).decode("ascii"), encoding="ascii")
    public_path.write_text(base64.b64encode(public).decode("ascii"), encoding="ascii")
    try:
        os.chmod(private_path, 0o600)
    except OSError:
        pass  # not meaningful on every filesystem (Windows)
    print(f"wrote {private_path} (keep it secret) and {public_path} (add it to the trusted keys)")
    return 0


def _build(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="advisory_build", description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--osv", action="append", required=True, type=Path, help="directory or .zip"
    )
    parser.add_argument("--out", required=True, type=Path, help="new or empty directory")
    parser.add_argument("--version", required=True, help="snapshot version label")
    parser.add_argument("--key", required=True, type=Path, help="private key file from `keygen`")
    parser.add_argument("--epss", type=Path)
    parser.add_argument("--kev", type=Path)
    parser.add_argument(
        "--license", default="", help="license of the advisory data, for attribution"
    )
    parser.add_argument("--built-at", default="", help="ISO timestamp (default: now)")
    args = parser.parse_args(argv)

    if args.out.exists() and (not args.out.is_dir() or any(args.out.iterdir())):
        return _fail(f"{args.out} exists and is not empty; choose a new directory")
    try:
        private = base64.b64decode(args.key.read_text(encoding="ascii"), validate=True)
        if len(private) != 32:
            raise ValueError("not a 32-byte key")
    except (OSError, binascii.Error, ValueError) as exc:
        return _fail(f"cannot use the private key {args.key}: {exc}")
    try:
        epss = load_epss(args.epss) if args.epss else {}
        kev = load_kev(args.kev) if args.kev else set()
    except EnrichmentError as exc:
        return _fail(str(exc))

    built_at = args.built_at or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        datetime.fromisoformat(built_at.replace("Z", "+00:00"))
    except ValueError:
        return _fail(
            f"--built-at {built_at!r} is not an ISO timestamp such as 2026-12-30T00:00:00Z"
        )
    meta = SnapshotMeta(args.version, built_at, ("osv",), (args.license,) if args.license else ())
    writer = SnapshotWriter(args.out, meta)
    unreadable = unusable = 0
    try:
        for source in args.osv:
            for _name, raw in _read_inputs(source):
                if raw is None:
                    unreadable += 1
                    continue
                try:
                    adv = parse_osv(raw.decode("utf-8"), source="osv", license=args.license)
                except (AdvisoryParseError, UnicodeDecodeError):
                    unreadable += 1
                    continue
                if adv is None:
                    unusable += 1
                    continue
                try:
                    writer.add(apply_enrichment(adv, epss, kev))
                except ValueError:  # e.g. a lone surrogate that cannot be written as UTF-8
                    unreadable += 1
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        return _fail(str(exc))
    if not writer.advisory_count:
        return _fail("no usable advisories were found in the inputs; nothing was written")
    manifest = writer.finish()
    sign_manifest(args.out, private)
    print(
        f"Built {args.out}: {manifest.counts['advisories']} advisories, "
        f"{manifest.counts['records']} package records"
    )
    for key, count in manifest.counts.items():
        if key.startswith("ecosystem:"):
            print(f"  {key.removeprefix('ecosystem:')}: {count}")
    print(f"skipped: {unreadable} unreadable, {unusable} without usable ranges")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        return _keygen(args[1:]) if args[:1] == ["keygen"] else _build(args)
    except SystemExit as exc:
        return int(exc.code or 0)


if __name__ == "__main__":
    sys.exit(main())
