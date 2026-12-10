"""Infrastructure-as-code engine: Kubernetes manifests, Terraform and CloudFormation, read structurally.

Entry point `analyze(files, checkpoint)`. Files that look like IaC but cannot be analysed (Helm templates, Go/Jinja
templating, broken syntax, Terraform JSON) are listed with the reason instead of being silently skipped, so the scan
summary never implies they were checked.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from app.codeguard.iac import cfn, hcl, k8s, lyaml, terraform
from app.codeguard.iac.common import Emitter, Resource, Unit
from app.codeguard.iac.rules import ALL_IDS, RULES
from app.codeguard.model import EngineFinding, SourceFile

__all__ = ["ALL_IDS", "RULES", "IacResult", "analyze"]

_K8S_HINT = re.compile(r"(?m)^\s*apiVersion\s*:|\"apiVersion\"\s*:")
_CFN_HINT = re.compile(r"AWS::|AWSTemplateFormatVersion")
_TEMPLATING = re.compile(r"\{\{|\{%|<%")
MAX_FILE = 1_500_000


@dataclass
class IacResult:
    findings: list[EngineFinding] = field(default_factory=list)
    resources: list[Resource] = field(default_factory=list)
    units: list[Unit] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        by_kind: dict[str, int] = defaultdict(int)
        for r in self.resources:
            by_kind[r.kind] += 1
        return {"files_recognised": len(self.units), "files_parsed": sum(1 for u in self.units if u.parsed),
                "files_not_analysed": [{"path": u.path, "kind": u.kind, "reason": u.note} for u in self.units if not u.parsed][:100],
                "resources": dict(by_kind), "findings": len(self.findings),
                "rules": len(ALL_IDS)}


def _is_yaml(path: str) -> bool:
    return path.lower().endswith((".yml", ".yaml", ".json", ".template"))


def analyze(files: list[SourceFile], checkpoint: Callable[[], None] = lambda: None) -> IacResult:
    out = IacResult()
    tf_by_dir: dict[str, list[tuple[Unit, list[str], list[hcl.Block]]]] = defaultdict(list)
    for sf in files:
        checkpoint()
        low = sf.path.lower()
        if low.endswith(".tf.json"):
            out.units.append(Unit(sf.path, "terraform", False, "Terraform JSON syntax is not read"))
            continue
        if sf.size > MAX_FILE:
            continue
        if low.endswith(".tf"):
            unit = Unit(sf.path, "terraform")
            mod = hcl.parse(sf.text)
            if not mod.ok:
                unit.parsed, unit.note = False, f"could not read HCL: {mod.error}"
                out.units.append(unit)
                continue
            out.units.append(unit)
            tf_by_dir[sf.path.rsplit("/", 1)[0] if "/" in sf.path else ""].append((unit, sf.text.splitlines(), mod.blocks))
            continue
        if not _is_yaml(low):
            continue
        is_k8s = bool(_K8S_HINT.search(sf.text))
        is_cfn = bool(_CFN_HINT.search(sf.text)) and "Resources" in sf.text
        if not (is_k8s or is_cfn):
            continue
        kind = "cloudformation" if is_cfn and not is_k8s else "kubernetes"
        unit = Unit(sf.path, kind)
        if _TEMPLATING.search(sf.text):
            unit.parsed, unit.note = False, "contains template syntax (Helm/Jinja); render it first, it is not evaluated"
            out.units.append(unit)
            continue
        docs, err = lyaml.load_all(sf.text)
        if err and not docs:
            unit.parsed, unit.note = False, f"could not parse: {err}"
            out.units.append(unit)
            continue
        if err:
            unit.note = f"partially parsed: {err}"
        em = Emitter(sf.path, sf.text.splitlines(), unit)
        recognised = False
        for doc in docs:
            if cfn.is_template(doc):
                unit.kind = "cloudformation"
                recognised = True
                cfn.analyze_doc(doc, em, unit)
            elif k8s.is_manifest(doc):
                unit.kind = "kubernetes"
                recognised = True
                k8s.analyze_doc(doc, em, unit)
            elif isinstance(doc, lyaml.LDict) and doc.get("kind") == "List" and isinstance(doc.get("items"), list):
                for item in doc["items"]:
                    if k8s.is_manifest(item):
                        recognised = True
                        k8s.analyze_doc(item, em, unit)
        if recognised:
            out.units.append(unit)
    for dir_units in tf_by_dir.values():
        terraform.analyze_module(dir_units)
    for u in out.units:
        out.findings.extend(u.findings)
        out.resources.extend(u.resources)
    if any(not u.parsed for u in out.units):
        out.warnings.append(f"{sum(1 for u in out.units if not u.parsed)} infrastructure file(s) could not be analysed (see the IaC inventory)")
    return out
