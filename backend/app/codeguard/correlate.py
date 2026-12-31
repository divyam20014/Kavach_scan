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
    source: str = "ignore"
    rule: str = ""
    fingerprint: str = ""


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
SECRET_ENGINES = frozenset({"secrets", "git_history", "sensitive_data"})
SECRET_RULES = frozenset({"CG-CRYPTO-010"})  # hard-coded cryptographic key
FIXTURE_PATH = _FIXTURE_PATH


def is_secret_finding(f: EngineFinding) -> bool:
    return f.engine in SECRET_ENGINES or f.rule_id in SECRET_RULES


def _mark_fixtures(findings: list[EngineFinding]) -> None:
    for f in findings:
        if not is_secret_finding(f) or not _FIXTURE_PATH.search(f.path):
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


MERGE_LINE_TOLERANCE = 2
#: credentials: two different keys on neighbouring lines are two findings, so only the same line merges
EXACT_LINE_CWES = frozenset({256, 259, 312, 321, 798})


def _flaw_class(f: EngineFinding) -> str:
    if f.cwe:
        return f"cwe-{f.cwe[0]}"
    return f.extra.get("vuln_class", "")


def _strength(f: EngineFinding) -> tuple[int, int, int]:
    sev = SEVERITIES.index(f.severity) if f.severity in SEVERITIES else len(SEVERITIES)
    return (-sev, _conf_rank(f.confidence), len(f.trace))


def _clusters(members: list[EngineFinding], tolerance: int) -> list[list[EngineFinding]]:
    """Groups of findings from different engines about one flaw: equal lines first, then chained
    within `tolerance`. A group never holds two findings of one engine."""
    groups: list[list[EngineFinding]] = []
    for f in sorted(members, key=lambda x: x.line):
        for g in groups:
            if g[0].line == f.line and all(x.engine != f.engine for x in g):
                g.append(f)
                break
        else:
            groups.append([f])
    if tolerance <= 0:
        return groups
    merged: list[list[EngineFinding]] = []
    for g in groups:  # ascending by first line
        last = merged[-1] if merged else None
        if (
            last is not None
            and g[0].line - max(x.line for x in last) <= tolerance
            and {x.engine for x in g}.isdisjoint({x.engine for x in last})
        ):
            last.extend(g)
        else:
            merged.append(list(g))
    return merged


def merge_engines(findings: list[EngineFinding]) -> tuple[list[EngineFinding], int]:
    """One finding per flaw when different engines report it: same file, same primary CWE, lines
    within MERGE_LINE_TOLERANCE. The strongest finding wins and names the others; two findings of
    one engine are never joined directly (that is the fingerprint's job), and a finding without a
    line (history) or without a class is never merged."""
    groups: dict[tuple[str, str], list[EngineFinding]] = {}
    keep: list[EngineFinding] = []
    for f in findings:
        cls = _flaw_class(f)
        if not cls or f.line <= 0:
            keep.append(f)
        else:
            groups.setdefault((f.path, cls), []).append(f)
    absorbed = 0
    for (_path, cls), members in groups.items():
        exact = cls.startswith("cwe-") and int(cls[4:] or 0) in EXACT_LINE_CWES
        for cl in _clusters(members, 0 if exact else MERGE_LINE_TOLERANCE):
            if len(cl) == 1:
                keep.append(cl[0])
                continue
            win = max(cl, key=_strength)
            others = [g for g in cl if g is not win]
            best_sev = min(
                (g.severity for g in cl if g.severity in SEVERITIES),
                key=SEVERITIES.index,
                default=win.severity,
            )
            if best_sev != win.severity:
                win.severity = best_sev
                win.extra["severity_basis"] = "highest of merged engines"
            win.confidence = max((g.confidence for g in cl), key=_conf_rank, default=win.confidence)
            win.trace = max((g.trace for g in cl), key=len)
            for g in others:  # what only a loser knew (route, class, source kind) is kept
                for k, v in g.extra.items():
                    win.extra.setdefault(k, v)
                win.impact = win.impact or g.impact
                win.secure_example = win.secure_example or g.secure_example
                win.remediation = win.remediation or g.remediation
            win.extra["also_reported_as"] = ",".join(
                sorted({g.rule_id for g in others} - {win.rule_id})
            )
            win.extra["merged_engines"] = ",".join(sorted({g.engine for g in cl}))
            win.extra["merged_locations"] = ",".join(f"{g.path}:{g.line}" for g in cl)
            absorbed += len(others)
            keep.append(win)
    order = {id(f): i for i, f in enumerate(findings)}
    keep.sort(key=lambda f: order.get(id(f), 0))
    return keep, absorbed


def correlate(findings: list[EngineFinding], endpoints: list[Endpoint], files: list[SourceFile]) -> Correlated:
    res = Correlated()
    supp = _inline_suppressions(files)
    # 1) suppression (only with an explicit rule id AND a reason; otherwise the finding stays and is annotated)
    kept: list[EngineFinding] = []
    for f in findings:
        entry = supp.get((f.path, f.line))
        if entry and (f.rule_id.upper() in entry[0] or "ALL" in entry[0]):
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
    merged, absorbed = merge_engines(list(best.values()))
    res.duplicates_merged += absorbed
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
