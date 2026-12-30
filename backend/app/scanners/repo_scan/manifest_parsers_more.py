"""Lockfile parsers for Cargo (`Cargo.lock`), RubyGems (`Gemfile.lock`), uv (`uv.lock`), Hex
(`mix.lock`) and Dart/Flutter (`pubspec.lock`).

Same contract as the other parsers: an entry that cannot be matched against a registry
(path, git or SDK dependencies, the project's own crates) is skipped, with a warning when it is
a dependency a reader might expect to be checked; a file that cannot be parsed yields a warning
and no packages, never a silent "zero dependencies".
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from app.scanners.repo_scan.manifest_parsers import ManifestPackage, ParseResult
from app.scanners.repo_scan.manifest_parsers_ext import _cap, _read


def _toml_packages(path: Path, rel: str) -> tuple[list[dict[str, object]], list[str]]:
    text, warnings = _read(path, rel)
    if text is None:
        return [], warnings
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError, RecursionError) as exc:
        return [], [f"{rel}: could not parse ({exc})"]
    entries = data.get("package", [])
    if not isinstance(entries, list):
        return [], [f"{rel}: could not parse (no [[package]] list)"]
    return [e for e in entries if isinstance(e, dict)], warnings


def parse_cargo_lock(path: Path, rel: str) -> ParseResult:
    entries, warnings = _toml_packages(path, rel)
    out: list[ManifestPackage] = []
    for e in entries:
        name, version, source = e.get("name"), e.get("version"), e.get("source")
        if not isinstance(name, str) or not isinstance(version, str):
            warnings.append(f"{rel}: skipped a malformed [[package]] entry")
        elif source is None:
            continue  # a workspace member: the project's own crate
        elif isinstance(source, str) and source.startswith("registry+"):
            out.append(ManifestPackage("cargo", name, version, rel))
        else:
            warnings.append(f"{rel}: {name} comes from a non-registry source -- skipped")
    _cap(out, warnings, rel)
    return out, warnings


def parse_uv_lock(path: Path, rel: str) -> ParseResult:
    entries, warnings = _toml_packages(path, rel)
    out: list[ManifestPackage] = []
    for e in entries:
        name, version, source = e.get("name"), e.get("version"), e.get("source")
        if not isinstance(name, str):
            warnings.append(f"{rel}: skipped a malformed [[package]] entry")
        elif not isinstance(source, dict) or "registry" not in source:
            if isinstance(source, dict) and source.keys() & {"git", "url", "path", "directory"}:
                warnings.append(f"{rel}: {name} comes from a non-registry source -- skipped")
            # editable and virtual sources are the project itself
        elif isinstance(version, str):
            out.append(ManifestPackage("pypi", name, version, rel))
    _cap(out, warnings, rel)
    return out, warnings


_GEM_SPEC = re.compile(r"^ {4}([A-Za-z0-9_.\-]+) \(([^)\s]+)\)\s*$")


def parse_gemfile_lock(path: Path, rel: str) -> ParseResult:
    text, warnings = _read(path, rel)
    if text is None:
        return [], warnings
    out: list[ManifestPackage] = []
    section = ""
    in_specs = False
    for line in text.splitlines():
        if line and not line.startswith(" "):
            section, in_specs = line.strip(), False
            continue
        if line.strip() == "specs:":
            in_specs = True
            continue
        match = _GEM_SPEC.match(line) if in_specs else None
        if not match:
            continue
        name, version = match.group(1), match.group(2).split("-", 1)[0]  # drop the platform
        if section == "GEM":
            package = ManifestPackage("gem", name, version, rel)
            if package not in out:  # one gem per platform variant in multi-platform lockfiles
                out.append(package)
        elif section in ("GIT", "PATH"):
            warnings.append(f"{rel}: {name} comes from a {section} source -- skipped")
    if not out and not warnings:
        warnings.append(f"{rel}: no gems found (could not parse, or the file lists none)")
    _cap(out, warnings, rel)
    return out, warnings


_MIX_HEX = re.compile(r'^\s*"[^"]+":\s*\{:hex,\s*:([A-Za-z0-9_]+),\s*"([^"]+)"')
_MIX_OTHER = re.compile(r'^\s*"([^"]+)":\s*\{:(git|path)\b')


def parse_mix_lock(path: Path, rel: str) -> ParseResult:
    text, warnings = _read(path, rel)
    if text is None:
        return [], warnings
    out: list[ManifestPackage] = []
    for line in text.splitlines():
        hex_match = _MIX_HEX.match(line)
        if hex_match:
            out.append(ManifestPackage("hex", hex_match.group(1), hex_match.group(2), rel))
            continue
        other = _MIX_OTHER.match(line)
        if other:
            warnings.append(
                f"{rel}: {other.group(1)} comes from a {other.group(2)} source -- skipped"
            )
    if not out and not warnings:
        warnings.append(f"{rel}: could not parse (no Hex packages found)")
    _cap(out, warnings, rel)
    return out, warnings


def parse_pubspec_lock(path: Path, rel: str) -> ParseResult:
    text, warnings = _read(path, rel)
    if text is None:
        return [], warnings
    out: list[ManifestPackage] = []
    in_packages = False
    name = source = version = ""

    def flush() -> None:
        if not name:
            return
        if source == "hosted" and version:
            out.append(ManifestPackage("pub", name, version, rel))
        elif source in ("git", "path"):
            warnings.append(f"{rel}: {name} comes from a {source} source -- skipped")

    for line in text.splitlines():
        if line and not line.startswith((" ", "#")):
            in_packages = line.strip() == "packages:"
            if not in_packages:
                flush()
                name = source = version = ""
            continue
        if not in_packages:
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        if indent == 2 and stripped.endswith(":"):
            flush()
            name, source, version = stripped[:-1], "", ""
        elif indent == 4 and stripped.startswith("source:"):
            source = stripped.partition(":")[2].strip().strip('"')
        elif indent == 4 and stripped.startswith("version:"):
            version = stripped.partition(":")[2].strip().strip('"')
    flush()
    if not out and not warnings:
        warnings.append(f"{rel}: could not parse (no hosted packages found)")
    _cap(out, warnings, rel)
    return out, warnings
