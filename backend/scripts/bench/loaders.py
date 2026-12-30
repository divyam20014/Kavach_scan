"""Parse each tool's JSON output into `BenchFinding` lists. Empty output is zero findings."""

from __future__ import annotations

import json
import re
from typing import Any

from bench.model import Area, BenchFinding, BenchInputError, normalize_path, redact

_CWE = re.compile(r"CWE-(\d+)", re.IGNORECASE)


def _load(text: str, tool: str) -> Any:
    if not text.strip():
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise BenchInputError(
            f"{tool}: output is not valid JSON ({exc.msg} at char {exc.pos})"
        ) from exc


def _is_empty(data: Any) -> bool:
    """None, [], {} or a dict whose values are all empty (`{"results": []}`)."""
    if data is None or data == [] or data == {}:
        return True
    return isinstance(data, dict) and all(v in ([], {}, None) for v in data.values())


def _expect(data: Any, kind: type, tool: str) -> Any:
    if not isinstance(data, kind):
        raise BenchInputError(f"{tool}: expected a JSON {kind.__name__}, got {type(data).__name__}")
    return data


def _records(container: Any, key: str, tool: str) -> list[dict[str, Any]]:
    """`container[key]` as a list of objects; null is an empty list, any other shape is an error."""
    value = container.get(key)
    if value is None:
        return []
    return _objects(value, tool, f"'{key}'")


def _objects(value: Any, tool: str, what: str) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        raise BenchInputError(f"{tool}: {what} should be a list, got {type(value).__name__}")
    for item in value:
        if not isinstance(item, dict):
            raise BenchInputError(f"{tool}: {what} should hold objects, got {type(item).__name__}")
    return value


def _int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _cwe(raw: Any) -> str:
    items = raw if isinstance(raw, list) else [raw]
    for item in items:
        m = _CWE.search(str(item))
        if m:
            return f"cwe-{m.group(1)}"
    return ""


def load_semgrep(text: str, root: str = "") -> list[BenchFinding]:
    data = _load(text, "semgrep")
    if data is None or data == []:
        return []
    out: list[BenchFinding] = []
    for r in _records(_expect(data, dict, "semgrep"), "results", "semgrep"):
        rule = str(r.get("check_id", ""))
        meta = (r.get("extra") or {}).get("metadata") or {}
        family = rule.split(".")[0] if "." in rule else rule
        out.append(
            BenchFinding(
                tool="semgrep",
                area="sast",
                path=normalize_path(str(r.get("path", "")), root),
                line=_int((r.get("start") or {}).get("line")),
                rule=rule,
                vuln_class=_cwe(meta.get("cwe")) or family or "unknown",
            )
        )
    return out


def load_trivy(text: str, root: str = "") -> list[BenchFinding]:
    data = _load(text, "trivy")
    if data is None or data == []:
        return []
    out: list[BenchFinding] = []
    for block in _records(_expect(data, dict, "trivy"), "Results", "trivy"):
        target = normalize_path(str(block.get("Target", "")), root)
        for v in _records(block, "Vulnerabilities", "trivy"):
            out.append(
                BenchFinding(
                    tool="trivy",
                    area="sca",
                    path=target,
                    line=0,
                    rule=str(v.get("VulnerabilityID", "")),
                    vuln_class="dependency",
                    package=str(v.get("PkgName", "")),
                    version=str(v.get("InstalledVersion", "")),
                    advisory=str(v.get("VulnerabilityID", "")),
                )
            )
    return out


def load_gitleaks(text: str, root: str = "") -> list[BenchFinding]:
    data = _load(text, "gitleaks")
    if _is_empty(data):
        return []
    return [
        BenchFinding(
            tool="gitleaks",
            area="secrets",
            path=normalize_path(str(r.get("File", "")), root),
            line=_int(r.get("StartLine")),
            rule=str(r.get("RuleID", "")),
            vuln_class="secret",
            secret_preview=redact(str(r.get("Secret", ""))),
        )
        for r in _objects(_expect(data, list, "gitleaks"), "gitleaks", "the report")
    ]


_AREAS = ("sast", "sca", "secrets")


def load_kavach(text: str, root: str = "") -> list[BenchFinding]:
    """Kavach's interchange: `{"findings": [{rule_id, path, line, area, vuln_class, ...}]}`."""
    data = _load(text, "kavach")
    if data is None or data == []:
        return []
    out: list[BenchFinding] = []
    for r in _records(_expect(data, dict, "kavach"), "findings", "kavach"):
        area: Area = r.get("area") if r.get("area") in _AREAS else "sast"
        out.append(
            BenchFinding(
                tool="kavach",
                area=area,
                path=normalize_path(str(r.get("path", "")), root),
                line=_int(r.get("line")),
                rule=str(r.get("rule_id", "")),
                vuln_class=str(r.get("vuln_class", "")).lower(),
                package=str(r.get("package", "")),
                version=str(r.get("version", "")),
                advisory=str(r.get("advisory", "")),
                secret_preview=redact(str(r.get("secret", ""))),
            )
        )
    return out
