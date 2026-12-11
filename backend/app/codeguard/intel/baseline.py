"""Security baseline and regression detection over the CodeGuard scan history of one project.

History comes from the scans' persisted ``codeguard_findings.json`` / ``codeguard_summary.json`` /
``codeguard_api_inventory.json`` outputs, so nothing here is invented: every number is a count of records in
those files. Findings are identified by their stable engine fingerprint (rule + file + anchor, not line).

Rules that keep the baseline honest:
* A baseline scan is never edited. A finding fixed later stays in the baseline listing, as ``fixed``.
* A finding that is absent from the head scan is only called ``fixed`` when the head scan actually ran the
  engine that produced it, with a complete result. Otherwise it is ``not_assessed``: absence is not a fix.
* A finding present before, missing at the base and back at the head is ``reopened``, not ``new``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}


@dataclass
class ScanSnapshot:
    scan_id: str
    finished_at: str
    branch: str
    commit: str
    source_kind: str
    completeness: str
    engines: dict[str, str]  # engine -> completed | failed | skipped
    findings: dict[str, dict[str, Any]]  # fingerprint -> brief
    endpoints: dict[tuple[str, str], dict[str, Any]]  # (method, path) -> endpoint
    marked_baseline: bool = False
    truncated: bool = False

    def brief(self) -> dict[str, Any]:
        sev: dict[str, int] = {}
        for f in self.findings.values():
            sev[f["severity"]] = sev.get(f["severity"], 0) + 1
        return {"scan_id": self.scan_id, "finished_at": self.finished_at, "branch": self.branch, "commit": self.commit,
                "source_kind": self.source_kind, "completeness": self.completeness, "findings": len(self.findings),
                "by_severity": sev, "baseline": self.marked_baseline}


def branch_key(source: dict[str, Any]) -> str:
    kind = source.get("kind", "")
    if kind == "upload":
        return f"upload:{source.get('filename', '')}"
    if kind == "git_url":
        return str(source.get("branch") or source.get("ref") or "(default branch)")
    return str(source.get("branch") or f"local:{source.get('path', '')}" or "(unknown)")


def snapshot_from_outputs(scan_id: str, finished_at: str, summary: dict[str, Any], findings: dict[str, Any],
                          inventory: dict[str, Any] | None, marked: bool = False) -> ScanSnapshot:
    src = summary.get("source") or {}
    f_by: dict[str, dict[str, Any]] = {}
    for f in findings.get("findings", []):
        if "fingerprint" in f:
            f_by[f["fingerprint"]] = {k: f.get(k) for k in ("fingerprint", "rule_id", "title", "severity", "confidence", "path", "line", "engine")}
    eps: dict[tuple[str, str], dict[str, Any]] = {}
    for e in (inventory or {}).get("endpoints", []):
        eps[(str(e.get("method")), str(e.get("path")))] = e
    engines = {e["name"]: e.get("status", "completed") for e in summary.get("engines", [])}
    return ScanSnapshot(scan_id, finished_at, branch_key(src), str(src.get("commit", "")), str(src.get("kind", "")),
                        str(summary.get("completeness", "partial")), engines, f_by, eps, marked,
                        truncated=len(f_by) >= 5000)


def choose_baseline(history: list[ScanSnapshot], branch: str) -> tuple[ScanSnapshot | None, str]:
    """Baseline for a branch: the latest scan an operator marked, else the first scan recorded for it."""
    scans = [s for s in history if s.branch == branch]
    if not scans:
        return None, "no scan exists for this branch"
    marked = [s for s in scans if s.marked_baseline]
    if marked:
        return marked[-1], "marked by an operator"
    return scans[0], "first scan recorded for this branch"


@dataclass
class Comparison:
    base: ScanSnapshot
    head: ScanSnapshot
    new: list[dict[str, Any]] = field(default_factory=list)
    existing: list[dict[str, Any]] = field(default_factory=list)
    fixed: list[dict[str, Any]] = field(default_factory=list)
    reopened: list[dict[str, Any]] = field(default_factory=list)
    not_assessed: list[dict[str, Any]] = field(default_factory=list)
    control_regressions: list[dict[str, Any]] = field(default_factory=list)
    new_exposures: list[dict[str, Any]] = field(default_factory=list)
    caveats: list[str] = field(default_factory=list)


def compare(base: ScanSnapshot, head: ScanSnapshot, history: list[ScanSnapshot]) -> Comparison:
    cmp = Comparison(base, head)
    earlier: set[str] = set()
    for s in history:
        if s.scan_id in (head.scan_id, base.scan_id):
            continue
        if s.finished_at <= head.finished_at:
            earlier |= set(s.findings)
    for fp, f in head.findings.items():
        if fp in base.findings:
            cmp.existing.append(f)
        elif fp in earlier:
            cmp.reopened.append({**f, "note": "present in an earlier scan, absent at the base, present again"})
        else:
            cmp.new.append(f)
    for fp, f in base.findings.items():
        if fp in head.findings:
            continue
        # Rule-engine findings carry their rule category (e.g. "cryptography") while engine statuses are named after
        # the engine that ran them ("sast"); without this mapping such a finding could never be assessed as fixed.
        from app.codeguard.engine import RULE_ENGINE

        eng = f.get("engine") or ""
        status = head.engines.get(RULE_ENGINE.get(eng, eng))
        if status != "completed":
            why = "engine did not run in the head scan" if status is None else f"engine {status} in the head scan"
            cmp.not_assessed.append({**f, "note": why})
        elif head.completeness != "complete":
            cmp.not_assessed.append({**f, "note": "head scan was partial; absence is not proof of a fix"})
        else:
            cmp.fixed.append(f)
    # security-control regressions on routes present in both scans, and routes new in the head scan
    for key, e_new in head.endpoints.items():
        e_old = base.endpoints.get(key)
        label = f"{key[0]} {key[1]}"
        if e_old is None:
            if e_new.get("auth") == "none-detected":
                cmp.new_exposures.append({"route": label, "file": e_new.get("file"), "line": e_new.get("line"),
                                          "detail": "new route with no authentication detected"})
            continue
        if e_old.get("auth") == "required" and e_new.get("auth") in ("none-detected", "public"):
            cmp.control_regressions.append({"route": label, "file": e_new.get("file"), "line": e_new.get("line"), "control": "authentication",
                                            "before": e_old.get("auth_evidence", ""), "after": e_new.get("auth")})
        if e_old.get("authz") in ("role-check", "ownership-check") and e_new.get("authz") == "none-detected":
            cmp.control_regressions.append({"route": label, "file": e_new.get("file"), "line": e_new.get("line"), "control": "authorization",
                                            "before": e_old.get("authz"), "after": "none-detected"})
    if base.truncated or head.truncated:
        cmp.caveats.append("a scan stored the maximum 5,000 findings; the comparison may be incomplete")
    if head.completeness != "complete":
        cmp.caveats.append("the head scan was partial (an engine failed or was skipped)")
    if base.commit and head.commit and base.commit == head.commit:
        cmp.caveats.append("both scans are of the same commit")
    if not base.commit or not head.commit:
        cmp.caveats.append("commit ids were not recorded for one of the scans (local path without git, or upload)")
    return cmp


def regressions(cmp: Comparison, threshold: str = "high") -> dict[str, Any]:
    t = SEV_RANK.get(threshold, 3)
    bad = [f for f in [*cmp.new, *cmp.reopened] if SEV_RANK.get(f["severity"], 0) >= t]
    return {"threshold": threshold, "new_or_reopened_at_or_above_threshold": bad,
            "control_regressions": cmp.control_regressions, "new_unauthenticated_routes": cmp.new_exposures,
            "detected": bool(bad or cmp.control_regressions or cmp.new_exposures)}


def comparison_dict(cmp: Comparison, threshold: str = "high") -> dict[str, Any]:
    return {"base": cmp.base.brief(), "head": cmp.head.brief(),
            "summary": {"new": len(cmp.new), "existing": len(cmp.existing), "fixed": len(cmp.fixed), "reopened": len(cmp.reopened),
                        "not_assessed": len(cmp.not_assessed), "control_regressions": len(cmp.control_regressions),
                        "new_unauthenticated_routes": len(cmp.new_exposures)},
            "new": cmp.new, "existing": cmp.existing, "fixed": cmp.fixed, "reopened": cmp.reopened, "not_assessed": cmp.not_assessed,
            "regression": regressions(cmp, threshold), "caveats": cmp.caveats}
