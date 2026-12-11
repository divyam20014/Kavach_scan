"""SARIF 2.1.0 output for CodeGuard findings.

Findings are already redacted when they leave the engines (no credential values, no code excerpts that carry one);
this writer additionally never emits `snippet` regions, so file contents are not copied into the report. Only
findings that exist in the head scan are results: findings fixed since the baseline are reported by the summary,
not as SARIF `absent` results, because an engine that did not run cannot show a fix.
"""

from __future__ import annotations

from typing import Any

from app.codeguard import ENGINE_VERSION

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "informational": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "informational": "0.0"}
MAX_RESULTS = 5000


def _uri(path: str) -> str:
    return path.replace("\\", "/").lstrip("/")


def _location(path: str, line: int, message: str = "") -> dict[str, Any]:
    loc: dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": _uri(path), "uriBaseId": "%SRCROOT%"},
                                                "region": {"startLine": max(1, int(line or 1))}}}
    if message:
        loc["message"] = {"text": message[:500]}
    return loc


def build(findings: list[dict[str, Any]], *, state_by_fingerprint: dict[str, str] | None = None,
          notifications: list[tuple[str, str]] | None = None, execution_successful: bool = True) -> dict[str, Any]:
    """`findings` are the stored evidence dictionaries. `state_by_fingerprint` maps to SARIF baselineState."""
    rules: list[dict[str, Any]] = []
    index: dict[str, int] = {}
    results: list[dict[str, Any]] = []
    for f in findings[:MAX_RESULTS]:
        rid = str(f["rule_id"])
        if rid not in index:
            index[rid] = len(rules)
            tags = [f"CWE-{c}" for c in f.get("cwe", [])[:10]] + list(f.get("owasp", []))[:5]
            rules.append({
                "id": rid, "name": rid.replace("-", ""),
                "shortDescription": {"text": str(f.get("title", rid))[:200]},
                "fullDescription": {"text": str(f.get("impact") or f.get("explanation") or f.get("title", rid))[:1000]},
                "help": {"text": str(f.get("remediation") or "See the finding message.")[:2000]},
                "defaultConfiguration": {"level": LEVEL.get(f["severity"], "warning")},
                "properties": {"tags": ["security", *tags], "security-severity": SECURITY_SEVERITY.get(f["severity"], "5.0")},
            })
        res: dict[str, Any] = {
            "ruleId": rid, "ruleIndex": index[rid], "level": LEVEL.get(f["severity"], "warning"),
            "message": {"text": str(f.get("message") or f.get("title", rid))[:2000]},
            "locations": [_location(f["path"], f.get("line", 1))],
            "partialFingerprints": {"kavachFingerprint/v1": f["fingerprint"]},
            "properties": {"severity": f["severity"], "confidence": f["confidence"], "engine": f.get("engine", ""),
                           **({"reachability": f["extra"]["reachability"]} if f.get("extra", {}).get("reachability") else {})},
        }
        state = (state_by_fingerprint or {}).get(f["fingerprint"])
        if state:
            res["baselineState"] = state
        trace = f.get("trace") or []
        if len(trace) > 1:
            res["codeFlows"] = [{"threadFlows": [{"locations": [{"location": _location(s["path"], s.get("line", 1), f"{s.get('kind', '')}: {s.get('description', '')}")}
                                                                for s in trace[:50]]}]}]
        results.append(res)
    invocation: dict[str, Any] = {"executionSuccessful": execution_successful}
    if notifications:
        invocation["toolExecutionNotifications"] = [{"level": lvl, "message": {"text": msg[:1000]}} for lvl, msg in notifications[:50]]
    return {"$schema": SCHEMA, "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "Kavach CodeGuard", "version": ENGINE_VERSION, "rules": rules}},
                      "results": results, "invocations": [invocation]}]}
