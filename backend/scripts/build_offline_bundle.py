"""Assemble an offline install bundle: the kavach wheel, a wheelhouse, checksums, install scripts.

The wheelhouse is a folder of wheels the operator downloaded beforehand; this script never downloads
anything. Before writing the zip it checks, offline, that pip can install the wheel from the
wheelhouse alone (`pip install --dry-run --no-index`), so a missing dependency fails here and not on
the target machine.

    python scripts/build_offline_bundle.py --wheel dist/vapt_workbench-0.0.1-py3-none-any.whl \\
        --wheelhouse wheelhouse --out kavach-bundle.zip
"""

from __future__ import annotations

import argparse
import hashlib
import os
import platform
import subprocess
import sys
import zipfile
from collections.abc import Callable
from pathlib import Path

PIP_TIMEOUT = 300


class BundleError(Exception):
    """The bundle cannot be built; the message says why."""


def default_verify(wheel: Path, wheelhouse: Path) -> None:
    cmd = [
        sys.executable, "-m", "pip", "install", "--dry-run", "--no-index", "--isolated",
        "--ignore-installed", "--only-binary=:all:", "--find-links", str(wheelhouse), str(wheel),
    ]  # fmt: skip
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PIP_")}
    try:
        done = subprocess.run(  # noqa: S603
            cmd, capture_output=True, text=True, timeout=PIP_TIMEOUT, check=False, env=env
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise BundleError(f"pip could not be run ({exc.__class__.__name__})") from exc
    if done.returncode != 0:
        tail = "\n".join((done.stderr or done.stdout).strip().splitlines()[-6:])
        raise BundleError(f"the wheelhouse cannot satisfy {wheel.name}:\n{tail}")


def _scripts(wheel_name: str) -> tuple[str, str]:
    sh = (
        '#!/bin/sh\nset -e\ncd "$(dirname "$0")"\n'
        f"python3 -m pip install --no-index --find-links wheelhouse wheel/{wheel_name}\n"
    )
    ps1 = (
        "$ErrorActionPreference = 'Stop'\nSet-Location $PSScriptRoot\n"
        f"python -m pip install --no-index --find-links wheelhouse wheel/{wheel_name}\n"
    )
    return sh, ps1


def _readme(wheel_name: str) -> str:
    return (
        f"Kavach offline bundle for {wheel_name}\n\n"
        f"Checked with Python {sys.version_info.major}.{sys.version_info.minor} on "
        f"{platform.platform()}.\n"
        "The wheelhouse must match the Python version and platform of the install machine.\n\n"
        "Install: run install.sh (Linux, macOS) or install.ps1 (Windows). Nothing is downloaded.\n"
        "Verify the files first with: sha256sum -c SHA256SUMS\n"
    )


def build(
    wheel: Path,
    wheelhouse: Path,
    out: Path,
    *,
    verify: Callable[[Path, Path], None] | None = None,
) -> list[str]:
    if not wheel.is_file() or wheel.suffix != ".whl":
        raise BundleError(f"not a wheel file: {wheel}")
    if not wheelhouse.is_dir():
        raise BundleError(f"wheelhouse is not a directory: {wheelhouse}")
    (verify or default_verify)(wheel, wheelhouse)
    members: dict[str, bytes] = {f"wheel/{wheel.name}": wheel.read_bytes()}
    for dep in sorted(wheelhouse.glob("*.whl")):
        if dep.name != wheel.name:
            members[f"wheelhouse/{dep.name}"] = dep.read_bytes()
    sums = "".join(f"{hashlib.sha256(b).hexdigest()}  {n}\n" for n, b in members.items())
    sh, ps1 = _scripts(wheel.name)
    extra = {
        "SHA256SUMS": sums,
        "install.sh": sh,
        "install.ps1": ps1,
        "README.txt": _readme(wheel.name),
    }
    tmp = out.with_name(out.name + ".tmp")
    try:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
            for name, data in members.items():
                z.writestr(name, data)
            for name, text in extra.items():
                z.writestr(name, text.encode("utf-8"))
        tmp.replace(out)
    finally:
        tmp.unlink(missing_ok=True)
    return [*members, *extra]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Build an offline install bundle (never downloads)")
    p.add_argument("--wheel", required=True, type=Path)
    p.add_argument("--wheelhouse", required=True, type=Path)
    p.add_argument("--out", required=True, type=Path)
    args = p.parse_args(argv)
    try:
        names = build(args.wheel, args.wheelhouse, args.out)
    except BundleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"wrote {args.out} ({len(names)} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
