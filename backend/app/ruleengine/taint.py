"""Intra-file taint mode (sources, sinks, sanitizers)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class TaintSpec:
    sources: tuple[Any, ...]
    sinks: tuple[Any, ...]
    sanitizers: tuple[Any, ...] = ()
