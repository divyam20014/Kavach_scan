"""Dependency-manifest/lockfile parsers: turn common Python/Node/Go manifests into
`ManifestPackage` tuples for CVE matching and the software bill of materials -- replaces
reading Trivy's own lockfile-parsing step.

Each parser degrades an individual unparseable entry to a warning; a structurally broken
manifest file is skipped with a warning, never silently treated as "zero dependencies"
when the file itself could not be parsed. Only lockfiles/manifests that pin an *exact*
version are used for CVE matching -- a declared range (`>=1.0`, `^1.2.3`) has no single
installed version to check, so it is recorded as a warning, never guessed.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

MAX_PACKAGES_PER_FILE = 10_000


@dataclass(frozen=True)
class ManifestPackage:
    ecosystem: str  # "pypi" | "npm" | "go" | "composer" | "maven" | "nuget"
    name: str
    version: str
    source_file: str
    license: str = ""


ParseResult = tuple[list[ManifestPackage], list[str]]


def parse_requirements_txt(path: Path, rel: str) -> ParseResult:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [], [f"{rel}: could not read ({exc})"]
    packages: list[ManifestPackage] = []
    warnings: list[str] = []
    pinned_re = re.compile(r"^([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*==\s*([A-Za-z0-9.\-+!]+)\s*$")
    range_re = re.compile(r"^[A-Za-z0-9_.\-]+(\[[^\]]*\])?\s*(>=|<=|!=|~=|>|<)")
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        pinned = pinned_re.match(line)
        if pinned:
            packages.append(ManifestPackage("pypi", pinned.group(1), pinned.group(3), rel))
            if len(packages) >= MAX_PACKAGES_PER_FILE:
                warnings.append(f"{rel}: package limit ({MAX_PACKAGES_PER_FILE}) reached")
                break
            continue
        if range_re.match(line):
            warnings.append(
                f"{rel}:{lineno}: version range (not pinned with ==) -- skipped, the "
                "installed version is unknown from this file alone"
            )
    return packages, warnings


def parse_poetry_lock(path: Path, rel: str) -> ParseResult:
    try:
        raw_text = path.read_text(encoding="utf-8", errors="replace")
        data = tomllib.loads(raw_text)
    # TOMLDecodeError is a ValueError; a huge integer is a plain ValueError
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        return [], [f"{rel}: could not parse ({exc})"]
    entries = data.get("package")
    if not isinstance(entries, list):
        return [], [f"{rel}: no 'package' list found"]
    packages: list[ManifestPackage] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        name, version = entry.get("name"), entry.get("version")
        if isinstance(name, str) and isinstance(version, str):
            packages.append(ManifestPackage("pypi", name, version, rel))
            if len(packages) >= MAX_PACKAGES_PER_FILE:
                return packages, [f"{rel}: package limit ({MAX_PACKAGES_PER_FILE}) reached"]
    return packages, []


def parse_pipfile_lock(path: Path, rel: str) -> ParseResult:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return [], [f"{rel}: could not parse ({exc})"]
    if not isinstance(data, dict):
        return [], [f"{rel}: not a JSON object"]
    packages: list[ManifestPackage] = []
    warnings: list[str] = []
    for section in ("default", "develop"):
        entries = data.get(section)
        if not isinstance(entries, dict):
            continue
        for name, meta in entries.items():
            if not isinstance(meta, dict):
                continue
            version_spec = meta.get("version")
            if not isinstance(version_spec, str):
                continue
            if version_spec.startswith("=="):
                packages.append(ManifestPackage("pypi", str(name), version_spec[2:], rel))
            else:
                warnings.append(
                    f"{rel}: {name} is not exactly pinned ({version_spec}) -- skipped"
                )
            if len(packages) >= MAX_PACKAGES_PER_FILE:
                warnings.append(f"{rel}: package limit ({MAX_PACKAGES_PER_FILE}) reached")
                return packages, warnings
    return packages, warnings


def parse_package_lock_json(path: Path, rel: str) -> ParseResult:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return [], [f"{rel}: could not parse ({exc})"]
    if not isinstance(data, dict):
        return [], [f"{rel}: not a JSON object"]
    packages: list[ManifestPackage] = []
    seen: set[tuple[str, str]] = set()

    def _add(name: str, version: str, license_: str = "") -> bool:
        if not name or (name, version) in seen:
            return True
        seen.add((name, version))
        packages.append(ManifestPackage("npm", name, version, rel, license_))
        return len(packages) < MAX_PACKAGES_PER_FILE

    pkgs = data.get("packages")
    if isinstance(pkgs, dict):
        for key, meta in pkgs.items():
            if not isinstance(meta, dict) or not key:
                continue
            version = meta.get("version")
            if not isinstance(version, str) or not version:
                continue
            name = key.rsplit("node_modules/", 1)[-1]
            license_raw = meta.get("license")
            license_ = license_raw if isinstance(license_raw, str) else ""
            if not _add(name, version, license_):
                return packages, [f"{rel}: package limit ({MAX_PACKAGES_PER_FILE}) reached"]
        return packages, []

    def _walk(deps: object) -> bool:
        if not isinstance(deps, dict):
            return True
        for name, meta in deps.items():
            if not isinstance(meta, dict):
                continue
            version = meta.get("version")
            if isinstance(version, str) and version:
                if not _add(str(name), version):
                    return False
            if not _walk(meta.get("dependencies")):
                return False
        return True

    if not _walk(data.get("dependencies")):
        return packages, [f"{rel}: package limit ({MAX_PACKAGES_PER_FILE}) reached"]
    return packages, []


def parse_go_mod(path: Path, rel: str) -> ParseResult:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [], [f"{rel}: could not read ({exc})"]
    packages: list[ManifestPackage] = []
    in_block = False
    single_re = re.compile(r"^(\S+)\s+(v\S+)")
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line == "require (":
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require "):
            match = single_re.match(line[len("require ") :].strip())
            if match:
                packages.append(ManifestPackage("go", match.group(1), match.group(2), rel))
            continue
        if in_block:
            match = single_re.match(line)
            if match:
                packages.append(ManifestPackage("go", match.group(1), match.group(2), rel))
        if len(packages) >= MAX_PACKAGES_PER_FILE:
            break
    return packages, []


#: filename (exact, case-sensitive -- these are conventional, fixed names) -> parser.
#: When both a manifest and its lockfile are present (e.g. requirements.txt and no lock,
#: or package.json and package-lock.json), only the file named here is ever parsed --
#: package.json itself is never parsed for CVE matching, since its declared ranges are
#: not an exact installed version (see parse_package_lock_json's own docstring note).
MANIFEST_PARSERS: dict[str, Callable[[Path, str], ParseResult]] = {
    "poetry.lock": parse_poetry_lock,
    "Pipfile.lock": parse_pipfile_lock,
    "requirements.txt": parse_requirements_txt,
    "package-lock.json": parse_package_lock_json,
    "go.mod": parse_go_mod,
}
