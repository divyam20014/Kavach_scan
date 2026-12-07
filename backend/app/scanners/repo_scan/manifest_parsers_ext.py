"""Additional manifest/lockfile parsers: yarn.lock, pnpm-lock.yaml, composer.lock, pom.xml,
Gradle build scripts, .csproj and NuGet packages.lock.json.

Same contract as `manifest_parsers`: only an *exact* declared version is returned as a package;
a range, a property placeholder that cannot be resolved from the same file, or a malformed file
becomes a warning -- never a guessed version and never a silent "zero dependencies".

Names are recorded as they appear in the manifest (Maven `group:artifact`, NuGet id, Composer
`vendor/package`). CVE matching is by the imported catalog's product name, so an ecosystem only
produces advisory matches where the catalog uses the same identifier; the packages still appear
in the software bill of materials either way.

XML is parsed with the standard library after rejecting any DOCTYPE/ENTITY declaration, which
removes the entity-expansion and external-entity attack surface of untrusted repositories.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

from app.scanners.repo_scan.manifest_parsers import (
    MAX_PACKAGES_PER_FILE,
    ManifestPackage,
    ParseResult,
)

MAX_FILE_BYTES = 8 * 1024 * 1024


def _read(path: Path, rel: str) -> tuple[str | None, list[str]]:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None, [f"{rel}: larger than {MAX_FILE_BYTES // (1024 * 1024)} MiB -- not parsed"]
        return path.read_text(encoding="utf-8", errors="replace"), []
    except OSError as exc:
        return None, [f"{rel}: could not read ({exc})"]


def _cap(packages: list[ManifestPackage], warnings: list[str], rel: str) -> None:
    if len(packages) > MAX_PACKAGES_PER_FILE:
        del packages[MAX_PACKAGES_PER_FILE:]
        warnings.append(f"{rel}: package limit ({MAX_PACKAGES_PER_FILE}) reached")


# `+` is only valid as semver build metadata (1.0+b1); a trailing `+` is a Gradle dynamic version.
_EXACT = re.compile(r"^[0-9][A-Za-z0-9._\-]*(?:\+[A-Za-z0-9.\-]+)?$")


def parse_yarn_lock(path: Path, rel: str) -> ParseResult:
    """Yarn classic (v1) and Berry. Each resolved block pins one version."""
    text, warnings = _read(path, rel)
    if text is None:
        return [], warnings
    packages: dict[tuple[str, str], ManifestPackage] = {}
    names: list[str] = []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw.startswith((" ", "\t")):
            # header: `"@scope/name@^1.0.0", name@~2.0:` (Berry adds an `npm:` protocol)
            names = []
            for spec in raw.rstrip(":").split(","):
                spec = spec.strip().strip('"')
                at = spec.rfind("@")
                if at > 0:
                    names.append(spec[:at])
            continue
        m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?\s*$', raw)
        if m and names:
            version = m.group(1)
            if _EXACT.match(version):
                for n in names:
                    packages[(n, version)] = ManifestPackage("npm", n, version, rel)
            else:
                warnings.append(
                    f"{rel}: unusual resolved version {version!r} for {names[0]} -- skipped"
                )
            names = []
    if not packages and text.strip() and "version" not in text:
        warnings.append(
            f"{rel}: no resolved packages found; the file may use an unsupported format"
        )
    out = list(packages.values())
    _cap(out, warnings, rel)
    return out, warnings


def parse_pnpm_lock(path: Path, rel: str) -> ParseResult:
    text, warnings = _read(path, rel)
    if text is None:
        return [], warnings
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return [], [f"{rel}: could not parse ({exc})"]
    if not isinstance(data, dict):
        return [], [f"{rel}: unexpected structure"]
    section = data.get("packages")
    if section is None:
        section = {}
    if not isinstance(section, dict):
        return [], [f"{rel}: unexpected 'packages' structure"]
    out: list[ManifestPackage] = []
    for key in section:
        # v5: /name/1.2.3 ; v6: /name@1.2.3 ; v9: name@1.2.3 (peer suffix in parentheses or _hash)
        k = str(key).lstrip("/").split("(")[0]
        m = re.match(r"^(@?[^@]+)@([0-9][^@_]*)$", k) or re.match(
            r"^(@?[^/]+(?:/[^/]+)?)/([0-9][^/_]*)$", k
        )
        if not m:
            warnings.append(f"{rel}: could not read package key {str(key)[:60]!r}")
            continue
        out.append(ManifestPackage("npm", m.group(1), m.group(2), rel))
    _cap(out, warnings, rel)
    return out, warnings


def parse_composer_lock(path: Path, rel: str) -> ParseResult:
    text, warnings = _read(path, rel)
    if text is None:
        return [], warnings
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return [], [f"{rel}: could not parse ({exc})"]
    out: list[ManifestPackage] = []
    for section in ("packages", "packages-dev"):
        for e in data.get(section, []) if isinstance(data, dict) else []:
            if (
                not isinstance(e, dict)
                or not isinstance(e.get("name"), str)
                or not isinstance(e.get("version"), str)
            ):
                warnings.append(f"{rel}: skipped a malformed {section} entry")
                continue
            v = e["version"].lstrip("v")
            if _EXACT.match(v):
                lic = e.get("license")
                out.append(
                    ManifestPackage(
                        "composer",
                        e["name"],
                        v,
                        rel,
                        ", ".join(lic) if isinstance(lic, list) else "",
                    )
                )
            else:
                warnings.append(
                    f"{rel}: {e['name']} has non-release version {e['version']!r} -- skipped"
                )
    _cap(out, warnings, rel)
    return out, warnings


def _safe_xml(text: str, rel: str) -> tuple[ET.Element | None, list[str]]:
    if re.search(r"<!(DOCTYPE|ENTITY)", text, re.I):
        return None, [
            f"{rel}: contains a DOCTYPE/ENTITY declaration -- not parsed "
            "(entity expansion is refused)"
        ]
    try:
        return ET.fromstring(text), []  # noqa: S314 -- DOCTYPE/ENTITY refused above
    except ET.ParseError as exc:
        return None, [f"{rel}: could not parse ({exc})"]


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child_text(el: ET.Element, name: str) -> str:
    for c in el:
        if _local(c.tag) == name:
            return (c.text or "").strip()
    return ""


def parse_pom_xml(path: Path, rel: str) -> ParseResult:
    text, warnings = _read(path, rel)
    if text is None:
        return [], warnings
    root, w = _safe_xml(text, rel)
    if root is None:
        return [], w
    props: dict[str, str] = {}
    for el in root.iter():
        if _local(el.tag) == "properties":
            for p in el:
                props[_local(p.tag)] = (p.text or "").strip()
    out: list[ManifestPackage] = []
    for dep in root.iter():
        if _local(dep.tag) != "dependency":
            continue
        g, a, v = (
            _child_text(dep, "groupId"),
            _child_text(dep, "artifactId"),
            _child_text(dep, "version"),
        )
        if not g or not a:
            continue
        m = re.fullmatch(r"\$\{([^}]+)\}", v)
        if m:
            v = props.get(m.group(1), "")
            if not v:
                warnings.append(
                    f"{rel}: {g}:{a} version comes from an unresolved property -- skipped"
                )
                continue
        if not v:
            warnings.append(
                f"{rel}: {g}:{a} has no version here (managed by a parent/BOM) -- skipped"
            )
        elif _EXACT.match(v):
            out.append(ManifestPackage("maven", f"{g}:{a}", v, rel))
        else:
            warnings.append(f"{rel}: {g}:{a} version {v!r} is a range or expression -- skipped")
    _cap(out, warnings, rel)
    return out, warnings


_GRADLE_DEP = re.compile(
    r"""(?:implementation|api|compileOnly|runtimeOnly|testImplementation|testRuntimeOnly|annotationProcessor|"""
    r"""compile|runtime|testCompile|classpath)\s*\(?\s*['"]([\w.\-]+):([\w.\-]+):([^'":\s)$]+)['"]"""
)
_GRADLE_VAR = re.compile(
    r"""(?:implementation|api|compileOnly|runtimeOnly|testImplementation|compile|runtime)\s*\(?\s*['"]([\w.\-]+):([\w.\-]+):[^'"]*\$"""
)


def parse_gradle(path: Path, rel: str) -> ParseResult:
    text, warnings = _read(path, rel)
    if text is None:
        return [], warnings
    out: list[ManifestPackage] = []
    for m in _GRADLE_DEP.finditer(text):
        g, a, v = m.groups()
        if _EXACT.match(v):
            out.append(ManifestPackage("maven", f"{g}:{a}", v, rel))
        else:
            warnings.append(f"{rel}: {g}:{a} version {v!r} is dynamic -- skipped")
    for m in _GRADLE_VAR.finditer(text):
        warnings.append(
            f"{rel}: {m.group(1)}:{m.group(2)} uses a variable version -- skipped (not resolved)"
        )
    _cap(out, warnings, rel)
    return out, warnings


def parse_csproj(path: Path, rel: str) -> ParseResult:
    text, warnings = _read(path, rel)
    if text is None:
        return [], warnings
    root, w = _safe_xml(text, rel)
    if root is None:
        return [], w
    out: list[ManifestPackage] = []
    for el in root.iter():
        if _local(el.tag) != "PackageReference":
            continue
        name = el.get("Include") or el.get("Update") or ""
        v = el.get("Version") or _child_text(el, "Version")
        if not name:
            continue
        if _EXACT.match(v):
            out.append(ManifestPackage("nuget", name, v, rel))
        else:
            warnings.append(
                f"{rel}: {name} version {v!r} is missing, a range, or a property -- skipped"
            )
    _cap(out, warnings, rel)
    return out, warnings


def parse_nuget_lock(path: Path, rel: str) -> ParseResult:
    text, warnings = _read(path, rel)
    if text is None:
        return [], warnings
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return [], [f"{rel}: could not parse ({exc})"]
    out: dict[tuple[str, str], ManifestPackage] = {}
    deps = data.get("dependencies", {}) if isinstance(data, dict) else {}
    for framework in deps.values() if isinstance(deps, dict) else []:
        for name, info in framework.items() if isinstance(framework, dict) else []:
            v = info.get("resolved", "") if isinstance(info, dict) else ""
            if _EXACT.match(str(v)):
                out[(name, v)] = ManifestPackage("nuget", name, v, rel)
            else:
                warnings.append(f"{rel}: {name} has no resolved version -- skipped")
    res = list(out.values())
    _cap(res, warnings, rel)
    return res, warnings
