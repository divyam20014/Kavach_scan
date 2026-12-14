"""Finding correlation, de-duplication, inline suppression and severity/confidence refinement.

Confidence and severity stay separate. The only severity change made here is evidence-backed:
a high-severity injection finding whose source is an HTTP input, with probable confidence, in a
handler the API engine resolved as reachable *without authentication* is raised one level to
critical. Everything else keeps its base severity.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.codeguard.model import CONFIDENCES, SEVERITIES, Endpoint, EngineFinding, SourceFile

CRITICAL_ELIGIBLE = {"sql_injection", "command_injection", "code_injection", "deserialization", "ssti"}
IGNORE = re.compile(r"codeguard[:\-]\s*ignore\s+([A-Z0-9\-, ]+?)(?:\s+(?:--|reason[:=])\s*(.+))?\s*$", re.I)


@dataclass
class Suppressed:
    rule_id: str
    path: str
    line: int
    reason: str


@dataclass
class Correlated:
    findings: list[EngineFinding] = field(default_factory=list)
    suppressed: list[Suppressed] = field(default_factory=list)
    duplicates_merged: int = 0


def _conf_rank(c: str) -> int:
    return len(CONFIDENCES) - CONFIDENCES.index(c) if c in CONFIDENCES else 0


def _sev_up(sev: str) -> str:
    i = SEVERITIES.index(sev) if sev in SEVERITIES else len(SEVERITIES) - 1
    return SEVERITIES[max(0, i - 1)]


# Test, e2e and fixture code holds throwaway credentials and keys. They are still reported (a real secret can be pasted into a
# test), but capped at "low" and tagged so a reviewer can filter them out of the headline numbers.
_FIXTURE_PATH = re.compile(
    r"(?i)(?:^|/)(?:tests?|spec|specs|__tests__|__mocks__|fixtures?|e2e|cypress|testdata)(?:/|$)|(?:^|/)test_\w+\.py$|"
    r"(?:^|/)conftest\.py$|\.(?:spec|test)\.[cm]?[jt]sx?$|_test\.(?:go|py)$")
_FIXTURE_ENGINES = frozenset({"secrets", "git_history", "sensitive_data"})
_FIXTURE_RULES = frozenset({"CG-CRYPTO-010"})  # hard-coded cryptographic key


def _mark_fixtures(findings: list[EngineFinding]) -> None:
    for f in findings:
        if not (f.engine in _FIXTURE_ENGINES or f.rule_id in _FIXTURE_RULES) or not _FIXTURE_PATH.search(f.path):
            continue
        f.extra["context"] = "test-fixture"
        if f.severity in SEVERITIES and SEVERITIES.index(f.severity) < SEVERITIES.index("low"):
            f.extra["severity_basis"] = f"capped at low (was {f.severity}): credential in test/e2e/fixture code"
            f.severity = "low"


def _inline_suppressions(files: list[SourceFile]) -> dict[tuple[str, int], tuple[set[str], str]]:
    out: dict[tuple[str, int], tuple[set[str], str]] = {}
    for sf in files:
        for i, line in enumerate(sf.text.splitlines(), start=1):
            if "codeguard" not in line.lower():
                continue
            m = IGNORE.search(line)
            if not m:
                continue
            ids = {x.strip().upper() for x in m.group(1).replace(",", " ").split() if x.strip()}
            reason = (m.group(2) or "").strip()
            for target in (i, i + 1):  # same line or the line after a standalone comment
                out[(sf.path, target)] = (ids, reason)
    return out


def correlate(findings: list[EngineFinding], endpoints: list[Endpoint], files: list[SourceFile]) -> Correlated:
    res = Correlated()
    supp = _inline_suppressions(files)
    # 1) suppression (only with an explicit rule id AND a reason; otherwise the finding stays and is annotated)
    kept: list[EngineFinding] = []
    for f in findings:
        entry = supp.get((f.path, f.line))
        if entry and (f.rule_id in entry[0] or "ALL" in entry[0]):
            if entry[1]:
                res.suppressed.append(Suppressed(f.rule_id, f.path, f.line, entry[1]))
                continue
            f.extra["suppression_ignored"] = "inline ignore without a reason is not honoured"
        kept.append(f)
    # 2) duplicates: same fingerprint -> keep the strongest evidence
    best: dict[str, EngineFinding] = {}
    for f in kept:
        cur = best.get(f.fingerprint)
        if cur is None:
            best[f.fingerprint] = f
            continue
        res.duplicates_merged += 1
        win, lose = (f, cur) if (_conf_rank(f.confidence), len(f.trace)) > (_conf_rank(cur.confidence), len(cur.trace)) else (cur, f)
        win.extra["also_reported_by"] = ",".join(sorted({win.extra.get("also_reported_by", ""), lose.engine} - {""}))
        best[f.fingerprint] = win
    merged = list(best.values())
    # 3) cross-engine: injection <-> endpoint reachability
    ep_by_file: dict[str, list[Endpoint]] = {}
    for e in endpoints:
        ep_by_file.setdefault(e.file, []).append(e)
    for f in merged:
        fn = f.extra.get("function", "")
        if not fn or f.path not in ep_by_file:
            continue
        for e in ep_by_file[f.path]:
            if e.handler == fn or e.handler.endswith("." + fn.split(".")[-1]) or fn.endswith(e.handler):
                f.extra.update({"endpoint": f"{e.method} {e.path}", "endpoint_auth": e.auth, "endpoint_authz": e.authz})
                if e.auth in ("none-detected", "public") and f.severity == "high" and f.confidence == "probable" \
                        and f.extra.get("vuln_class") in CRITICAL_ELIGIBLE and f.extra.get("source_kind") == "http":
                    f.severity = _sev_up(f.severity)
                    f.extra["severity_basis"] = f"raised to critical: reachable without authentication via {e.method} {e.path}"
                break
    # 4) cross-engine: secrets in history vs working tree
    head_fp = {f.extra["value_fingerprint"] for f in merged if f.engine == "secrets" and "value_fingerprint" in f.extra}
    for f in merged:
        if f.engine == "git_history" and f.extra.get("value_fingerprint") in head_fp:
            f.extra["also_in_head"] = "true"
    # 5) related findings on the same handler (authz + injection on the same route)
    by_route: dict[str, list[EngineFinding]] = {}
    for f in merged:
        key = f.extra.get("endpoint") or (f"{f.extra.get('method', '')} {f.extra.get('route', '')}" if f.extra.get("route") else "")
        if key.strip():
            by_route.setdefault(key, []).append(f)
    for group in by_route.values():
        if len(group) > 1:
            fps = [g.fingerprint[:12] for g in group]
            for g in group:
                g.extra["related"] = ",".join(x for x in fps if x != g.fingerprint[:12])
    # 6) test/e2e/fixture context
    _mark_fixtures(merged)
    res.findings = sorted(merged, key=lambda f: (SEVERITIES.index(f.severity) if f.severity in SEVERITIES else 9,
                                                 -_conf_rank(f.confidence), f.path, f.line))
    return res
