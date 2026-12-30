"""Normalised finding model shared by every benchmark tool loader."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Area = Literal["sast", "sca", "secrets"]


class BenchInputError(ValueError):
    """A tool's output could not be read; the message names the tool."""


@dataclass(frozen=True)
class BenchFinding:
    tool: str
    area: Area
    path: str
    line: int
    rule: str
    vuln_class: str
    package: str = ""
    version: str = ""
    advisory: str = ""
    secret_preview: str = ""


@dataclass(frozen=True)
class AnswerItem:
    area: Area
    path: str
    line: int
    vuln_class: str
    package: str = ""
    advisory: str = ""


def normalize_path(path: str, root: str = "") -> str:
    """Forward slashes, scan-root prefix and leading `./` removed. Case is kept."""
    p = path.replace("\\", "/")
    r = root.replace("\\", "/").rstrip("/")
    if r and (p == r or p.startswith(r + "/")):
        p = p[len(r) :].lstrip("/")
    while p.startswith("./"):
        p = p[2:]
    return p


def redact(secret: str) -> str:
    """First four characters plus an ellipsis; an empty secret stays empty."""
    return secret[:4] + "…" if secret else ""
