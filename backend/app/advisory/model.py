"""Advisory data model, package-name normalisation and purl building.

No network and no third-party service: advisories reach Kavach as a signed snapshot file.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal
from urllib.parse import quote

EventKind = Literal["introduced", "fixed", "last_affected", "limit"]
RangeType = Literal["SEMVER", "ECOSYSTEM"]


@dataclass(frozen=True)
class Event:
    kind: EventKind
    value: str


@dataclass(frozen=True)
class AffectedRange:
    type: RangeType
    events: tuple[Event, ...]


@dataclass(frozen=True)
class AffectedPackage:
    ecosystem: str
    name: str
    purl: str
    ranges: tuple[AffectedRange, ...]
    versions: tuple[str, ...]


@dataclass(frozen=True)
class Advisory:
    id: str
    aliases: tuple[str, ...]
    summary: str
    severity: str
    cvss: str
    cwe: tuple[str, ...]
    published: str
    modified: str
    withdrawn: str
    packages: tuple[AffectedPackage, ...]
    references: tuple[str, ...]
    source: str
    license: str
    epss: float | None = None
    kev: bool = False


_LOWERCASE = {"npm", "crates.io", "rubygems", "nuget", "packagist", "hex", "pub"}
_PYPI_RUNS = re.compile(r"[-_.]+")


def normalize_name(ecosystem: str, name: str) -> str:
    """The spelling under which a package is stored and looked up."""
    eco = ecosystem.lower()
    if eco == "pypi":
        return _PYPI_RUNS.sub("-", name).lower()
    if eco in _LOWERCASE:
        return name.lower()
    return name


_PURL_TYPE = {
    "pypi": "pypi",
    "npm": "npm",
    "maven": "maven",
    "go": "golang",
    "crates.io": "cargo",
    "rubygems": "gem",
    "nuget": "nuget",
    "packagist": "composer",
    "hex": "hex",
    "pub": "pub",
}


def build_purl(ecosystem: str, name: str) -> str:
    """A package URL for the package, e.g. `pkg:npm/%40scope/pkg`."""
    eco = ecosystem.lower()
    norm = normalize_name(ecosystem, name)
    if eco in ("debian", "ubuntu"):
        return f"pkg:deb/{eco}/{quote(norm, safe='/')}"
    kind = _PURL_TYPE.get(eco)
    if kind is None:
        return f"pkg:generic/{quote(norm, safe='/')}"
    if eco == "maven":
        norm = norm.replace(":", "/", 1)
    return f"pkg:{kind}/{quote(norm, safe='/')}"
