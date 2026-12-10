"""Container engine: Dockerfiles and Compose files.

Entry point `analyze(files, root, checkpoint)`. This is definition analysis only: no image is built, pulled, unpacked or
scanned, so vulnerabilities in a base image or its packages are NOT detected here. Files that cannot be read are listed
with the reason.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.codeguard.container import compose, dockerfile
from app.codeguard.container.rules import ALL_IDS, RULES
from app.codeguard.iac import lyaml
from app.codeguard.iac.common import Emitter, Resource, Unit
from app.codeguard.model import EngineFinding, SourceFile

__all__ = ["ALL_IDS", "RULES", "ContainerResult", "analyze"]

_DOCKERFILE = re.compile(r"(?i)(^|/)(dockerfile|containerfile)([.\-_][^/]*)?$|\.(dockerfile|containerfile)$")
_COMPOSE_NAME = re.compile(r"(?i)(^|/)(docker-)?compose([.\-_][^/]*)?\.ya?ml$")
_TEMPLATING = re.compile(r"\{\{|\{%")
MAX_FILE = 1_500_000


@dataclass
class ContainerResult:
    findings: list[EngineFinding] = field(default_factory=list)
    resources: list[Resource] = field(default_factory=list)
    units: list[Unit] = field(default_factory=list)
    images: list[dict[str, Any]] = field(default_factory=list)
    services: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        finals = [i for i in self.images if i["final"]]
        return {"files_recognised": len(self.units), "files_parsed": sum(1 for u in self.units if u.parsed),
                "files_not_analysed": [{"path": u.path, "kind": u.kind, "reason": u.note} for u in self.units if not u.parsed][:100],
                "dockerfiles": len({i["file"] for i in self.images}), "stages": len(self.images), "compose_services": len(self.services),
                "final_images_running_as_root": sum(1 for i in finals if i["user"] in ("", "root", "0")),
                "final_images_pinned_by_digest": sum(1 for i in finals if i["pinned_by_digest"]),
                "findings": len(self.findings), "rules": len(ALL_IDS)}


def analyze(files: list[SourceFile], root: Path | None = None, checkpoint: Callable[[], None] = lambda: None) -> ContainerResult:
    out = ContainerResult()
    for sf in files:
        checkpoint()
        if sf.size > MAX_FILE:
            continue
        if _DOCKERFILE.search(sf.path):
            unit = Unit(sf.path, "dockerfile")
            if _TEMPLATING.search(sf.text):
                unit.parsed, unit.note = False, "contains template syntax; render it first, it is not evaluated"
            else:
                out.images.extend(dockerfile.analyze(sf.path, sf.text, unit, root)["images"])  # type: ignore[arg-type]
            out.units.append(unit)
        elif _COMPOSE_NAME.search(sf.path) or (sf.path.lower().endswith((".yml", ".yaml")) and re.search(r"(?m)^services\s*:", sf.text)):
            unit = Unit(sf.path, "compose")
            docs, err = lyaml.load_all(sf.text)
            recognised = any(compose.is_compose(d) for d in docs)
            if not recognised and not _COMPOSE_NAME.search(sf.path):
                continue
            if err and not docs:
                unit.parsed, unit.note = False, f"could not parse: {err}"
            elif _TEMPLATING.search(sf.text):
                unit.parsed, unit.note = False, "contains template syntax; render it first, it is not evaluated"
            else:
                em = Emitter(sf.path, sf.text.splitlines(), unit, RULES, "container", "container_kind")
                for d in docs:
                    if compose.is_compose(d):
                        out.services.extend(compose.analyze_doc(d, em, unit))
                if err:
                    unit.note = f"partially parsed: {err}"
            out.units.append(unit)
    for u in out.units:
        out.findings.extend(u.findings)
        out.resources.extend(u.resources)
    if any(not u.parsed for u in out.units):
        out.warnings.append(f"{sum(1 for u in out.units if not u.parsed)} container file(s) could not be analysed (see the container inventory)")
    return out
