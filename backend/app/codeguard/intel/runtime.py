"""Runtime-to-source correlation: join CodeGuard findings with Kavach DAST / API-scan results.

Join key: the HTTP endpoint (method + path template vs runtime URL path) plus vulnerability class (CWE family).
Statuses for a source finding that belongs to an endpoint:

* ``runtime_confirmed``  – a runtime finding of the same class exists on that endpoint, is not marked a false
                           positive, and has probable/confirmed confidence or automated/manual evidence.
* ``runtime_correlated`` – runtime evidence exists on that endpoint but does not confirm this class (a different
                           class, or the same class at potential/unverified confidence).
* ``not_reproduced``     – a runtime check for this class ran against that endpoint and passed. This is NOT
                           proof the source weakness is absent (coverage, authentication, payloads and state
                           matter); the status never lowers or removes the finding.
* ``inconclusive``       – the endpoint was exercised at runtime but no check for this class produced a usable
                           pass or finding (skipped, errored, observation only, or no such check exists).
* ``static_only``        – no runtime scan observed that endpoint, or the finding has no HTTP endpoint.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

STATUSES = ("runtime_confirmed", "runtime_correlated", "not_reproduced", "inconclusive", "static_only")

CLASS_BY_CWE: dict[int, str] = {
    89: "sql_injection", 564: "sql_injection", 943: "nosql_injection", 78: "command_injection", 77: "command_injection",
    94: "code_injection", 95: "code_injection", 79: "xss", 80: "xss", 22: "path_traversal", 23: "path_traversal", 36: "path_traversal",
    73: "path_traversal", 98: "path_traversal", 918: "ssrf", 601: "open_redirect", 611: "xxe", 502: "deserialization", 90: "ldap_injection",
    643: "xpath_injection", 1336: "template_injection", 287: "broken_authentication", 306: "broken_authentication", 288: "broken_authentication",
    384: "session_management", 613: "session_management", 285: "broken_access_control", 862: "broken_access_control", 863: "broken_access_control",
    639: "broken_access_control", 284: "broken_access_control", 269: "broken_access_control", 200: "information_disclosure",
    213: "information_disclosure", 359: "information_disclosure", 532: "information_disclosure", 209: "information_disclosure",
    319: "transport_security", 295: "transport_security", 326: "weak_crypto", 327: "weak_crypto", 328: "weak_crypto", 330: "weak_crypto",
    352: "csrf", 942: "cors", 346: "cors", 1021: "clickjacking", 16: "misconfiguration", 693: "misconfiguration",
}
_PARAM = re.compile(r"\{[^}/]*\}|<[^>/]*>|:[A-Za-z_]\w*|\[[^\]/]*\]|\$\{[^}/]*\}")


def classes_of(cwes: list[int]) -> set[str]:
    return {CLASS_BY_CWE[c] for c in cwes if c in CLASS_BY_CWE}


def template_regex(route: str) -> re.Pattern[str]:
    """Regex for a route template: any `{id}` / `<int:id>` / `:id` / `[id]` segment matches one URL segment."""
    route = route.split("?")[0]
    if not route.startswith("/"):
        route = "/" + route
    parts: list[str] = []
    pos = 0
    for m in _PARAM.finditer(route):
        parts.append(re.escape(route[pos:m.start()]))
        parts.append("[^/]+")
        pos = m.end()
    parts.append(re.escape(route[pos:]))
    return re.compile("^" + "".join(parts).rstrip("/") + "/?$")


def url_path(url: str) -> str:
    try:
        p = urlsplit(url).path
    except ValueError:
        return ""
    return p or "/"


@dataclass
class RuntimeFinding:
    finding_id: str
    scan_id: str
    title: str
    path: str  # URL path
    method: str
    parameter: str
    cwe: list[int]
    category: str
    confidence: str
    verification: str
    analyst_status: str
    severity: str


@dataclass
class CoverageRow:
    scan_id: str
    rule_id: str
    outcome: str  # pass | finding | observation | skipped | error
    path: str
    classes: set[str]


@dataclass
class Correlation:
    fingerprint: str
    status: str
    reason: str
    endpoint: str = ""
    classes: list[str] = field(default_factory=list)
    runtime_findings: list[dict[str, Any]] = field(default_factory=list)
    checks: list[dict[str, Any]] = field(default_factory=list)
    caveat: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"fingerprint": self.fingerprint, "status": self.status, "reason": self.reason, "endpoint": self.endpoint,
                "classes": self.classes, "runtime_findings": self.runtime_findings, "checks": self.checks, "caveat": self.caveat}


NOT_REPRODUCED_CAVEAT = ("A runtime check that did not reproduce this weakness is not evidence that it does not exist: payload coverage, "
                         "authentication state, data and environment all limit what a runtime scan can see. The source finding stays open.")


def correlate(source_findings: list[dict[str, Any]], runtime: list[RuntimeFinding], coverage: list[CoverageRow],
              runtime_scans_seen: int) -> list[Correlation]:
    """`source_findings`: dicts with fingerprint, cwe (list[int]), category, method, route (endpoint) or empty."""
    out: list[Correlation] = []
    for sf in source_findings:
        fp = sf["fingerprint"]
        method, route = sf.get("method") or "", sf.get("route") or ""
        if not route:
            out.append(Correlation(fp, "static_only", "the finding is not associated with an HTTP endpoint, so there is nothing to correlate at runtime"))
            continue
        rx = template_regex(route)
        classes = classes_of(sf.get("cwe", [])) or ({sf["vuln_class_hint"]} if sf.get("vuln_class_hint") else set())
        label = f"{method} {route}".strip()

        def on_endpoint(path: str, m: str, _rx: re.Pattern[str] = rx, _method: str = method) -> bool:
            return bool(_rx.match(path.rstrip("/") or "/")) and (not _method or not m or m == _method)
        rt_here = [r for r in runtime if on_endpoint(r.path, r.method) and r.analyst_status != "false_positive"]
        same_class = [r for r in rt_here if classes & classes_of(r.cwe)] if classes else []
        confirmed = [r for r in same_class if r.confidence in ("confirmed", "probable") or r.verification in ("automated_evidence", "manually_verified")]
        cov_here = [c for c in coverage if on_endpoint(c.path, "")]
        if confirmed:
            out.append(Correlation(fp, "runtime_confirmed", "a runtime finding of the same class was reported on this endpoint", label, sorted(classes),
                                   [_rf(r) for r in confirmed[:5]]))
            continue
        if rt_here:
            why = ("a runtime finding of the same class exists but with potential/unverified confidence" if same_class
                   else "runtime findings exist on this endpoint but none is of this vulnerability class")
            out.append(Correlation(fp, "runtime_correlated", why, label, sorted(classes), [_rf(r) for r in (same_class or rt_here)[:5]]))
            continue
        cls_cov = [c for c in cov_here if classes & c.classes]
        passed = [c for c in cls_cov if c.outcome == "pass"]
        if passed:
            out.append(Correlation(fp, "not_reproduced", "a runtime check of this class passed on this endpoint", label, sorted(classes), [],
                                   [{"scan_id": c.scan_id, "rule_id": c.rule_id, "outcome": c.outcome} for c in passed[:5]], NOT_REPRODUCED_CAVEAT))
            continue
        if cov_here:
            reason = ("checks of this class ran but were skipped, errored or only observed" if cls_cov
                      else "the endpoint was exercised but no check for this vulnerability class ran against it")
            out.append(Correlation(fp, "inconclusive", reason, label, sorted(classes), [],
                                   [{"scan_id": c.scan_id, "rule_id": c.rule_id, "outcome": c.outcome} for c in (cls_cov or cov_here)[:5]]))
            continue
        reason = ("no runtime scan has been run for this project" if runtime_scans_seen == 0
                  else "no runtime scan observed this endpoint")
        out.append(Correlation(fp, "static_only", reason, label, sorted(classes)))
    return out


def _rf(r: RuntimeFinding) -> dict[str, Any]:
    return {"finding_id": r.finding_id, "scan_id": r.scan_id, "title": r.title, "method": r.method, "path": r.path, "parameter": r.parameter,
            "severity": r.severity, "confidence": r.confidence, "verification": r.verification}


def summarize(corr: list[Correlation]) -> dict[str, int]:
    out = dict.fromkeys(STATUSES, 0)
    for c in corr:
        out[c.status] += 1
    return out
