"""CodeGuard security-intelligence API: attack paths, reachability, application security graph, sensitive-data
flows, baseline / regression, runtime-to-source correlation and the dashboard aggregate.

Everything is read from the persisted scan outputs and canonical records of ONE project (the isolation unit of
this single-operator deployment). A scan id from another project is a 404, never data.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from statistics import median
from typing import Annotated, Any

from fastapi import APIRouter, Query
from fastapi.responses import JSONResponse

from app.api.deps import Repository
from app.codeguard import logic, remediate
from app.codeguard.intel import baseline as bl
from app.codeguard.intel import runtime as rt
from app.codeguard.intel import sbom as sbom_mod
from app.codeguard.intel.graph import EDGE_TYPES, NODE_TYPES
from app.codeguard.intel.policy import build_policy
from app.core.errors import NotFoundError, ValidationFailedError
from app.models.audit import AuditAction
from app.models.common import StrictModel
from app.storage.errors import RecordNotFoundError, RecordTooLargeError, StorageError
from app.storage.paths import is_link_like
from app.storage.repository import MAX_PAGE_SIZE, StorageRepository

router = APIRouter(prefix="/api", tags=["codeguard-intelligence"])

MAX_HISTORY = 100
OPEN_STATUSES_EXCLUDED = {"fixed", "false_positive", "accepted_risk"}
SLA_DEFAULT_DAYS = {"critical": 7, "high": 30, "medium": 90, "low": 180, "informational": 365}
ThresholdQ = Annotated[str, Query(pattern=r"^(critical|high|medium|low|informational)$")]


# --------------------------------------------------------------------------------------- helpers

def _read(repo: StorageRepository, project_id: str, scan_id: str, name: str, *, required: bool = True) -> dict[str, Any]:
    try:
        return json.loads(repo.read_scan_output(project_id, scan_id, name))  # type: ignore[no-any-return]
    except RecordNotFoundError as exc:
        if required:
            raise NotFoundError("CodeGuard intelligence output not found for that scan (it may predate this feature, or the engine did not run)") from exc
        return {}
    except RecordTooLargeError as exc:
        raise ValidationFailedError(f"{name} is larger than the read limit") from exc
    except json.JSONDecodeError as exc:
        raise ValidationFailedError(f"{name} is not valid JSON") from exc


def _codeguard_scan(repo: StorageRepository, project_id: str, scan_id: str) -> Any:
    try:
        scan = repo.get_scan(project_id, scan_id)  # 404 when the scan belongs to another project
    except RecordNotFoundError as exc:
        raise NotFoundError("Scan not found") from exc
    if scan.module.value != "codeguard":
        raise NotFoundError("That scan is not a CodeGuard scan")
    return scan


def _all_scans(repo: StorageRepository, project_id: str, modules: set[str], states: set[str]) -> list[Any]:
    out: list[Any] = []
    offset = 0
    while True:
        page = repo.list_scans(project_id, module=modules, state=states, sort="created_at", descending=False, offset=offset, limit=MAX_PAGE_SIZE)
        out.extend(page.items)
        offset += len(page.items)
        if not page.items or offset >= page.total or len(out) >= 2000:
            return out


def _history(repo: StorageRepository, project_id: str) -> list[bl.ScanSnapshot]:
    scans = _all_scans(repo, project_id, {"codeguard"}, {"completed", "completed_with_warnings"})[-MAX_HISTORY:]
    snaps: list[bl.ScanSnapshot] = []
    for s in scans:
        try:
            summary = json.loads(repo.read_scan_output(project_id, s.scan_id, "codeguard_summary.json"))
            findings = json.loads(repo.read_scan_output(project_id, s.scan_id, "codeguard_findings.json"))
        except (RecordNotFoundError, RecordTooLargeError, json.JSONDecodeError):
            continue
        try:
            inv = json.loads(repo.read_scan_output(project_id, s.scan_id, "codeguard_api_inventory.json"))
        except (RecordNotFoundError, RecordTooLargeError, json.JSONDecodeError):
            inv = None
        try:
            marker = json.loads(repo.read_scan_output(project_id, s.scan_id, "codeguard_baseline.json"))
        except (RecordNotFoundError, RecordTooLargeError, json.JSONDecodeError):
            marker = None
        finished = (s.finished_at or s.updated_at).isoformat()
        snaps.append(bl.snapshot_from_outputs(s.scan_id, finished, summary, findings, inv, bool(marker and marker.get("baseline"))))
    snaps.sort(key=lambda x: x.finished_at)
    return snaps


def _snap_by_id(history: list[bl.ScanSnapshot], scan_id: str) -> bl.ScanSnapshot:
    for s in history:
        if s.scan_id == scan_id:
            return s
    raise NotFoundError(f"Scan {scan_id} is not a completed CodeGuard scan of this project")


def _latest(history: list[bl.ScanSnapshot], *, branch: str = "", commit: str = "") -> bl.ScanSnapshot:
    pool = [s for s in history if (not branch or s.branch == branch) and (not commit or (s.commit and s.commit.startswith(commit)))]
    if not pool:
        raise NotFoundError("No completed CodeGuard scan matches that branch/commit")
    return pool[-1]


# ----------------------------------------------------------------------- per-scan intelligence

@router.get("/codeguard/data-policy")
def default_data_policy() -> dict[str, Any]:
    """The built-in sensitive-data classification policy (override per scan with the `data_policy` parameter)."""
    return {"categories": build_policy().describe(),
            "how_to_override": {"categories": {"password": {"enabled": False},
                                               "loyalty_card": {"patterns": ["loyalty_?(card|no)"], "sensitivity": "medium", "label": "Loyalty card"}}}}


@router.get("/projects/{project_id}/scans/{scan_id}/codeguard/attack-paths")
def attack_paths(project_id: str, scan_id: str, repo: Repository, risk: Annotated[str, Query(max_length=20)] = "",
                 kind: Annotated[str, Query(max_length=20)] = "") -> dict[str, Any]:
    _codeguard_scan(repo, project_id, scan_id)
    data = _read(repo, project_id, scan_id, "codeguard_attack_paths.json")
    paths = [p for p in data.get("paths", []) if (not risk or p["risk"] == risk) and (not kind or p["kind"] == kind)]
    return {"scan_id": scan_id, "summary": data.get("summary", {}), "total": len(paths), "paths": paths, "limitations": data.get("limitations", [])}


@router.get("/projects/{project_id}/scans/{scan_id}/codeguard/reachability")
def reachability(project_id: str, scan_id: str, repo: Repository, state: Annotated[str, Query(max_length=30)] = "",
                 limit: Annotated[int, Query(ge=1, le=1000)] = 300) -> dict[str, Any]:
    _codeguard_scan(repo, project_id, scan_id)
    data = _read(repo, project_id, scan_id, "codeguard_reachability.json")
    findings = {f["fingerprint"]: f for f in _read(repo, project_id, scan_id, "codeguard_findings.json").get("findings", [])}
    rows = []
    for r in data.get("findings", []):
        if state and r["state"] != state:
            continue
        f = findings.get(r["fingerprint"], {})
        rows.append({**r, "rule_id": f.get("rule_id"), "title": f.get("title"), "severity": f.get("severity"), "file": f.get("path"), "line": f.get("line")})
    return {"scan_id": scan_id, "summary": data.get("summary", {}), "call_graph": data.get("call_graph", {}), "total": len(rows),
            "findings": rows[:limit], "limitations": data.get("limitations", [])}


@router.get("/projects/{project_id}/scans/{scan_id}/codeguard/graph")
def security_graph(project_id: str, scan_id: str, repo: Repository, node_type: Annotated[str, Query(max_length=30)] = "",
                   q: Annotated[str, Query(max_length=100)] = "", neighbors_of: Annotated[str, Query(max_length=200)] = "",
                   limit: Annotated[int, Query(ge=1, le=2000)] = 300) -> dict[str, Any]:
    """Filtered view of the normalised graph: counts always; nodes/edges for a type, text query or one node's neighbourhood."""
    _codeguard_scan(repo, project_id, scan_id)
    if node_type and node_type not in NODE_TYPES:
        raise ValidationFailedError(f"node_type must be one of {NODE_TYPES}")
    g = _read(repo, project_id, scan_id, "codeguard_graph.json")
    nodes = g.get("nodes", [])
    edges = g.get("edges", [])
    keep: set[str]
    if neighbors_of:
        keep = {neighbors_of}
        for e in edges:
            if e["source"] == neighbors_of:
                keep.add(e["target"])
            elif e["target"] == neighbors_of:
                keep.add(e["source"])
    else:
        needle = q.lower()
        keep = {n["id"] for n in nodes if (not node_type or n["type"] == node_type) and (not needle or needle in n["label"].lower())}
    sel = [n for n in nodes if n["id"] in keep][:limit]
    ids = {n["id"] for n in sel}
    sel_edges = [e for e in edges if e["source"] in ids and e["target"] in ids][: limit * 4]
    return {"scan_id": scan_id, "counts": g.get("counts", {}), "node_types": list(NODE_TYPES), "edge_types": list(EDGE_TYPES),
            "nodes": sel, "edges": sel_edges, "returned_nodes": len(sel), "matched_nodes": len(keep)}


@router.get("/projects/{project_id}/scans/{scan_id}/codeguard/dataflow")
def dataflow(project_id: str, scan_id: str, repo: Repository, category: Annotated[str, Query(max_length=40)] = "",
             risk: Annotated[str, Query(pattern=r"^(finding|none|)$")] = "") -> dict[str, Any]:
    _codeguard_scan(repo, project_id, scan_id)
    data = _read(repo, project_id, scan_id, "codeguard_dataflow.json")
    flows = [f for f in data.get("flows", []) if (not category or f["category"] == category) and (not risk or f["risk"] == risk)]
    by_cat: dict[str, dict[str, int]] = {}
    for f in data.get("flows", []):
        c = by_cat.setdefault(f["category"], {"flows": 0, "risky": 0})
        c["flows"] += 1
        c["risky"] += f["risk"] == "finding"
    return {"scan_id": scan_id, "total": len(flows), "flows": flows[:1000], "by_category": by_cat, "policy": data.get("policy", []),
            "note": "Identifier names, categories and locations only; values are never read or stored."}


# ------------------------------------------------------------------------ runtime correlation

def _runtime_inputs(repo: StorageRepository, project_id: str) -> tuple[list[rt.RuntimeFinding], list[rt.CoverageRow], int]:
    from app.scanners.apisec import rules as _api_rules  # noqa: F401 - registers the API rules in the shared registry
    from app.scanners.webapp.rules import RULES as WEB_RULES

    findings: list[rt.RuntimeFinding] = []
    offset = 0
    while offset < 5000:
        page = repo.list_findings(project_id, offset=offset, limit=MAX_PAGE_SIZE, sort="created_at", descending=False)
        for f in page.items:
            if f.category.startswith("codeguard_") or f.merged_into or not f.url:
                continue
            findings.append(rt.RuntimeFinding(f.finding_id, f.scan_id or "", f.title, rt.url_path(str(f.url)), f.method or "", f.parameter,
                                              list(f.cwe_ids), f.category, f.confidence.value, f.verification_state, f.analyst_status.value, f.severity.value))
        offset += len(page.items)
        if not page.items or offset >= page.total:
            break
    scans = _all_scans(repo, project_id, {"web_app", "api_security"}, {"completed", "completed_with_warnings"})
    cov: list[rt.CoverageRow] = []
    for s in scans[-30:]:
        try:
            data = json.loads(repo.read_scan_output(project_id, s.scan_id, "coverage.json"))
        except (RecordNotFoundError, RecordTooLargeError, json.JSONDecodeError):
            continue
        for r in data.get("results", []):
            rule = WEB_RULES.get(r.get("rule_id", ""))
            m = re.search(r"https?://\S+", r.get("subject", ""))
            path = rt.url_path(m.group(0)) if m else (re.search(r"/[\w./{}:\-<>]*", r.get("subject", "")) or [""])[0] if r.get("subject") else ""
            if not path:
                continue
            cov.append(rt.CoverageRow(s.scan_id, r.get("rule_id", ""), r.get("outcome", ""), path, rt.classes_of(list(rule.cwe)) if rule else set()))
    return findings, cov, len(scans)


def _source_findings_for_correlation(repo: StorageRepository, project_id: str, scan_id: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    findings = _read(repo, project_id, scan_id, "codeguard_findings.json").get("findings", [])
    reach = {r["fingerprint"]: r for r in _read(repo, project_id, scan_id, "codeguard_reachability.json", required=False).get("findings", [])}
    out: list[dict[str, Any]] = []
    for f in findings:
        ex = f.get("extra") or {}
        entry = (reach.get(f["fingerprint"]) or {}).get("entry") or {}
        method = ex.get("method") or entry.get("method") or ""
        route = ex.get("route") or entry.get("path") or ""
        if not route and ex.get("endpoint"):
            m = re.match(r"([A-Z]+)\s+(\S+)", ex["endpoint"])
            if m:
                method, route = m.group(1), m.group(2)
        out.append({"fingerprint": f["fingerprint"], "cwe": f.get("cwe", []), "method": method, "route": route, "rule_id": f["rule_id"],
                    "title": f["title"], "severity": f["severity"], "path": f["path"], "line": f["line"]})
    return out, {}


@router.get("/projects/{project_id}/scans/{scan_id}/codeguard/runtime-correlation")
def runtime_correlation(project_id: str, scan_id: str, repo: Repository, status: Annotated[str, Query(max_length=30)] = "") -> dict[str, Any]:
    scan = _codeguard_scan(repo, project_id, scan_id)
    src, _ = _source_findings_for_correlation(repo, project_id, scan_id)
    runtime_findings, coverage, n_scans = _runtime_inputs(repo, project_id)
    corr = rt.correlate(src, runtime_findings, coverage, n_scans)
    meta = {s["fingerprint"]: s for s in src}
    summary_doc = _read(repo, project_id, scan_id, "codeguard_summary.json", required=False)
    source = summary_doc.get("source", {})
    rows = [{**c.as_dict(), **{k: meta[c.fingerprint][k] for k in ("rule_id", "title", "severity", "path", "line")}} for c in corr
            if not status or c.status == status]
    return {"scan_id": scan_id, "repository": {"branch": source.get("branch") or source.get("ref"), "commit": source.get("commit"),
                                               "kind": source.get("kind")}, "assessment": scan.project_id,
            "summary": rt.summarize(corr), "runtime_scans_available": n_scans, "runtime_findings_considered": len(runtime_findings),
            "total": len(rows), "findings": rows[:1000],
            "notes": ["Correlation joins method + route template to the runtime URL path and a vulnerability class (CWE family); host names are not compared.",
                      rt.NOT_REPRODUCED_CAVEAT]}


# -------------------------------------------------------------------- baseline and regression

@router.get("/projects/{project_id}/codeguard/history")
def scan_history(project_id: str, repo: Repository) -> dict[str, Any]:
    repo.get_project(project_id)
    h = _history(repo, project_id)
    branches: dict[str, int] = {}
    for s in h:
        branches[s.branch] = branches.get(s.branch, 0) + 1
    return {"scans": [s.brief() for s in h], "branches": branches}


@router.get("/projects/{project_id}/codeguard/baseline")
def get_baseline(project_id: str, repo: Repository, branch: Annotated[str, Query(max_length=200)] = "") -> dict[str, Any]:
    repo.get_project(project_id)
    h = _history(repo, project_id)
    if not h:
        return {"baseline": None, "reason": "no completed CodeGuard scan exists yet"}
    br = branch or h[-1].branch
    base, why = bl.choose_baseline(h, br)
    if base is None:
        raise NotFoundError("No CodeGuard scan exists for that branch")
    latest = [s for s in h if s.branch == br][-1]
    out: dict[str, Any] = {"branch": br, "baseline": base.brief(), "baseline_reason": why, "latest": latest.brief()}
    if latest.scan_id != base.scan_id:
        out["comparison"] = bl.comparison_dict(bl.compare(base, latest, h))
    return out


class BaselineRequest(StrictModel):
    scan_id: str


@router.post("/projects/{project_id}/codeguard/baseline")
def set_baseline(project_id: str, body: BaselineRequest, repo: Repository) -> dict[str, Any]:
    """Mark a completed CodeGuard scan as the baseline for its branch. The scan's findings are never changed."""
    scan = _codeguard_scan(repo, project_id, body.scan_id)
    if scan.state.value not in ("completed", "completed_with_warnings"):
        raise ValidationFailedError("Only a completed scan can be a baseline")
    marker = {"baseline": True, "marked_at": datetime.now(UTC).isoformat(), "actor": "local-operator"}
    repo.write_scan_output(project_id, body.scan_id, "codeguard_baseline.json", json.dumps(marker).encode())
    repo.audit.record(AuditAction.CODEGUARD_BASELINE_SET, project_id=project_id, target_ids=[body.scan_id], metadata={})
    return {"scan_id": body.scan_id, **marker}


@router.get("/projects/{project_id}/codeguard/regression")
def regression(project_id: str, repo: Repository, base: Annotated[str, Query(max_length=64)] = "", head: Annotated[str, Query(max_length=64)] = "",
               base_branch: Annotated[str, Query(max_length=200)] = "", head_branch: Annotated[str, Query(max_length=200)] = "",
               base_commit: Annotated[str, Query(max_length=40, pattern=r"^[0-9a-f]*$")] = "",
               head_commit: Annotated[str, Query(max_length=40, pattern=r"^[0-9a-f]*$")] = "",
               threshold: ThresholdQ = "high") -> dict[str, Any]:
    """Compare two scans chosen by id, by branch (latest scan on each) or by commit prefix.

    With only `head` (or nothing) the head is compared with the baseline of its branch.
    """
    repo.get_project(project_id)
    h = _history(repo, project_id)
    if not h:
        raise NotFoundError("No completed CodeGuard scan exists for this project")
    head_s = _snap_by_id(h, head) if head else _latest(h, branch=head_branch, commit=head_commit)
    if base or base_branch or base_commit:
        base_s = _snap_by_id(h, base) if base else _latest(h, branch=base_branch, commit=base_commit)
        mode = "explicit"
    else:
        b, _why = bl.choose_baseline(h, head_s.branch)
        if b is None:
            raise NotFoundError("No baseline exists for that branch")
        base_s, mode = b, "baseline"
    cmp = bl.compare(base_s, head_s, h)
    out = bl.comparison_dict(cmp, threshold)
    out["mode"] = mode
    out["kind"] = "branch" if base_s.branch != head_s.branch else ("commit" if base_s.commit != head_s.commit else "scan")
    return out


# ------------------------------------------------------------------------------- dashboard

def _scan_intel(repo: StorageRepository, project_id: str, scan_id: str) -> dict[str, Any]:
    return {"summary": _read(repo, project_id, scan_id, "codeguard_summary.json", required=False),
            "reach": _read(repo, project_id, scan_id, "codeguard_reachability.json", required=False),
            "paths": _read(repo, project_id, scan_id, "codeguard_attack_paths.json", required=False),
            "flows": _read(repo, project_id, scan_id, "codeguard_dataflow.json", required=False),
            "findings": _read(repo, project_id, scan_id, "codeguard_findings.json", required=False).get("findings", []),
            "inventory": _read(repo, project_id, scan_id, "codeguard_api_inventory.json", required=False).get("endpoints", [])}


@router.get("/projects/{project_id}/codeguard/intelligence")
def intelligence_dashboard(project_id: str, repo: Repository, scan_id: Annotated[str, Query(max_length=64)] = "",
                           branch: Annotated[str, Query(max_length=200)] = "",
                           sla_critical: Annotated[int, Query(ge=1, le=3650)] = SLA_DEFAULT_DAYS["critical"],
                           sla_high: Annotated[int, Query(ge=1, le=3650)] = SLA_DEFAULT_DAYS["high"],
                           sla_medium: Annotated[int, Query(ge=1, le=3650)] = SLA_DEFAULT_DAYS["medium"],
                           sla_low: Annotated[int, Query(ge=1, le=3650)] = SLA_DEFAULT_DAYS["low"]) -> dict[str, Any]:
    """Every figure here is a count or a ratio over stored scan outputs and canonical finding records."""
    repo.get_project(project_id)
    h = _history(repo, project_id)
    if not h:
        return {"empty": True, "reason": "No completed CodeGuard scan exists for this project yet."}
    head = _snap_by_id(h, scan_id) if scan_id else (_latest(h, branch=branch) if branch else h[-1])
    branch_hist = [s for s in h if s.branch == head.branch and s.finished_at <= head.finished_at]
    intel = _scan_intel(repo, project_id, head.scan_id)
    sev_order = ["critical", "high", "medium", "low", "informational"]
    # trend + new vs existing per consecutive pair
    trend: list[dict[str, Any]] = []
    regress_scans = 0
    for i, s in enumerate(branch_hist):
        row = {**s.brief(), "new": None, "fixed": None, "reopened": None, "regression": None}
        if i > 0:
            c = bl.compare(branch_hist[i - 1], s, branch_hist)
            row.update({"new": len(c.new), "fixed": len(c.fixed), "reopened": len(c.reopened), "regression": bl.regressions(c)["detected"]})
            regress_scans += bool(row["regression"])
        trend.append(row)
    base, base_why = bl.choose_baseline(h, head.branch)
    vs_base = None
    if base is not None and base.scan_id != head.scan_id:
        c = bl.compare(base, head, h)
        vs_base = {"baseline_scan": base.scan_id, "baseline_reason": base_why, **{k: v for k, v in bl.comparison_dict(c)["summary"].items()}}
    # reachability / exposure
    rsum = (intel["reach"] or {}).get("summary", {})
    # sensitive data
    flows = intel["flows"].get("flows", [])
    cats: dict[str, dict[str, int]] = {}
    sinks: dict[str, int] = {}
    for f in flows:
        cat = cats.setdefault(f["category"], {"flows": 0, "risky": 0})
        cat["flows"] += 1
        if f["risk"] == "finding":
            cat["risky"] += 1
            sinks[f["sink"]] = sinks.get(f["sink"], 0) + 1
    # dependency risk
    dep = [f for f in intel["findings"] if f.get("engine") == "dependencies"]
    dep_sev = {s: sum(1 for f in dep if f["severity"] == s) for s in sev_order}
    pkgs: dict[str, int] = {}
    for f in dep:
        key = (f.get("extra") or {}).get("package", "?")
        pkgs[key] = pkgs.get(key, 0) + 1
    # posture facts
    eps = intel["inventory"]
    posture = {"routes": len(eps), "routes_with_authentication": sum(1 for e in eps if e.get("auth") == "required"),
               "routes_unauthenticated": sum(1 for e in eps if e.get("auth") == "none-detected"),
               "routes_public": sum(1 for e in eps if e.get("auth") == "public"),
               "routes_with_authorization": sum(1 for e in eps if e.get("authz") in ("role-check", "ownership-check")),
               "secrets": sum(1 for f in intel["findings"] if f.get("engine") in ("secrets", "git_history")),
               "open_critical_or_high": sum(1 for f in intel["findings"] if f["severity"] in ("critical", "high")),
               "completeness": head.completeness}
    # remediation SLA over canonical records (not the scan snapshot)
    sla_days = {"critical": sla_critical, "high": sla_high, "medium": sla_medium, "low": sla_low, "informational": SLA_DEFAULT_DAYS["informational"]}
    now = datetime.now(UTC)
    open_rows: list[dict[str, Any]] = []
    fixed_days: list[float] = []
    offset = 0
    while offset < 10000:
        page = repo.list_findings(project_id, offset=offset, limit=MAX_PAGE_SIZE, sort="created_at", descending=False)
        for f in page.items:
            if not f.category.startswith("codeguard_") or f.merged_into:
                continue
            age = (now - f.created_at).total_seconds() / 86400
            if f.analyst_status.value == "fixed":
                fixed_days.append((f.updated_at - f.created_at).total_seconds() / 86400)
            elif f.analyst_status.value not in OPEN_STATUSES_EXCLUDED:
                open_rows.append({"severity": f.severity.value, "age_days": age, "breach": age > sla_days.get(f.severity.value, 365)})
        offset += len(page.items)
        if not page.items or offset >= page.total:
            break
    sla = {"targets_days": sla_days, "open": len(open_rows), "open_breaching": sum(1 for r in open_rows if r["breach"]),
           "by_severity": {s: {"open": sum(1 for r in open_rows if r["severity"] == s), "breaching": sum(1 for r in open_rows if r["severity"] == s and r["breach"]),
                               "oldest_days": round(max([r["age_days"] for r in open_rows if r["severity"] == s], default=0), 1)} for s in sev_order},
           "fixed": len(fixed_days), "median_days_to_fix_approx": round(median(fixed_days), 1) if fixed_days else None,
           "note": "Open age is measured from the finding's first record time. Time-to-fix uses the record's last update time, so it is approximate."}
    # runtime correlation
    rtc: dict[str, int] | None = None
    try:
        src, _ = _source_findings_for_correlation(repo, project_id, head.scan_id)
        rfs, cov, n = _runtime_inputs(repo, project_id)
        rtc = rt.summarize(rt.correlate(src, rfs, cov, n))
    except NotFoundError:
        rtc = None
    paths = (intel["paths"] or {}).get("paths", [])
    return {"empty": False, "scan": head.brief(), "branch": head.branch, "branches": sorted({s.branch for s in h}), "trend": trend,
            "vs_baseline": vs_base, "regression_scans": regress_scans,
            "reachability": {"by_state": rsum.get("by_state", {}), "exposure": rsum.get("exposure_of_reachable_findings", {}),
                             "call_graph": (intel["reach"] or {}).get("call_graph", {})},
            "attack_paths": {"summary": (intel["paths"] or {}).get("summary", {}),
                             "top": [{k: p[k] for k in ("id", "title", "kind", "risk", "confidence", "exposure", "reachability")} for p in paths[:8]]},
            "sensitive_data": {"by_category": cats, "risky_by_sink": sinks, "findings": sum(1 for f in intel["findings"] if f.get("engine") == "sensitive_data")},
            "dependency_risk": {"findings": len(dep), "by_severity": dep_sev, "top_packages": sorted(pkgs.items(), key=lambda kv: -kv[1])[:8],
                                "note": "Only vulnerable declared dependencies matched against the imported advisory catalog; the package inventory is on the scan's SBOM tab."},
            "posture": posture, "sla": sla, "runtime_correlation": rtc,
            "intelligence": intel["summary"].get("intelligence", {"status": "unavailable"})}


# ------------------------------------------------------------------------------------------- SBOM
SBOM_LIMITATIONS = [
    "Only exactly-pinned packages declared in supported manifests/lockfiles are listed; ranges, BOM/parent-managed versions and unsupported manifests are not.",
    "No installed-package, image or binary inspection is performed.",
    "Licences are what a manifest declares (currently npm lockfile entries); nothing is inferred from licence texts and no licence policy verdict is made.",
    "Direct versus transitive is not known, so no dependency graph is exported.",
    "SPDX export omits advisories; CycloneDX carries the advisories matched by the dependency engine (needs an imported advisory catalog).",
]


def _subject(summary: dict[str, Any]) -> str:
    src = summary.get("source") or {}
    raw = str(src.get("url") or src.get("path") or src.get("filename") or "repository").rstrip("/\\")
    name = re.split(r"[/\\]", raw)[-1]
    return re.sub(r"\.git$", "", name)[:120] or "repository"


@router.get("/projects/{project_id}/scans/{scan_id}/codeguard/sbom")
def sbom_inventory(project_id: str, scan_id: str, repo: Repository, q: Annotated[str, Query(max_length=100)] = "",
                   ecosystem: Annotated[str, Query(max_length=20)] = "") -> dict[str, Any]:
    """The package inventory of a scan (exactly-pinned packages from supported manifests) with a licence summary."""
    _codeguard_scan(repo, project_id, scan_id)
    data = _read(repo, project_id, scan_id, "codeguard_sbom.json")
    comps = [c for c in data.get("components", []) if (not ecosystem or c["ecosystem"] == ecosystem) and (not q or q.lower() in c["name"].lower())]
    return {"scan_id": scan_id, "summary": data.get("summary", {}), "warnings": data.get("warnings", []), "total": len(comps),
            "components": comps[:2000], "truncated": len(comps) > 2000, "formats": ["cyclonedx", "spdx"],
            "limitations": SBOM_LIMITATIONS}


@router.get("/projects/{project_id}/scans/{scan_id}/codeguard/sbom/export")
def sbom_export(project_id: str, scan_id: str, repo: Repository,
                format: Annotated[str, Query(pattern=r"^(cyclonedx|spdx)$")] = "cyclonedx") -> JSONResponse:  # noqa: A002
    """Download the inventory as CycloneDX 1.5 or SPDX 2.3 JSON. CycloneDX also carries the advisories matched by the dependency engine."""
    from app.codeguard import ENGINE_VERSION

    scan = _codeguard_scan(repo, project_id, scan_id)
    data = _read(repo, project_id, scan_id, "codeguard_sbom.json")
    summary = _read(repo, project_id, scan_id, "codeguard_summary.json", required=False)
    comps = [sbom_mod.Component(c["ecosystem"], c["name"], c["version"], c["purl"], list(c.get("licenses", [])), list(c.get("sources", [])))
             for c in data.get("components", [])]
    created = scan.finished_at or scan.updated_at
    subject = _subject(summary)
    if format == "spdx":
        doc = sbom_mod.to_spdx(comps, subject=subject, scan_id=scan_id, tool_version=ENGINE_VERSION, created=created)
    else:
        findings = _read(repo, project_id, scan_id, "codeguard_findings.json", required=False).get("findings", [])
        adv = [{"id": f.get("rule_id", ""), "package": (f.get("extra") or {}).get("package", ""), "version": (f.get("extra") or {}).get("version", ""),
                "severity": f.get("severity", ""), "description": f.get("message", ""),
                **{k: (f.get("extra") or {}).get(k, "") for k in ("cvss", "fixed_versions", "kev", "epss")},
                "source": ("Kavach advisory snapshot " + (f.get("extra") or {})["snapshot"]) if (f.get("extra") or {}).get("snapshot") else ""}
               for f in findings if f.get("engine") == "dependencies"]
        doc = sbom_mod.to_cyclonedx(comps, adv, subject=subject, scan_id=scan_id, tool_version=ENGINE_VERSION, created=created)
    return JSONResponse(doc, headers={"Content-Disposition": f'attachment; filename="sbom-{format}-{scan_id[-8:]}.json"',
                                      "Cache-Control": "no-store"})


# ------------------------------------------------------------------------------------------- IaC

IAC_LIMITATIONS = [
    "Kubernetes manifests, Terraform (.tf) and CloudFormation (YAML/JSON) are read structurally; nothing is planned, rendered or applied.",
    "Helm templates, Jinja/Go-templated files, kustomize overlays, Terraform JSON, modules, variables, count/for_each and values supplied outside the repository are not evaluated; unreadable files are listed.",
    "Absent-setting findings (for example no public access block) can be satisfied elsewhere (account level, another module, a policy engine) and are marked accordingly.",
    "Other IaC dialects (Pulumi, CDK, Bicep, ARM, Ansible, Helm charts) are not analysed.",
]


@router.get("/projects/{project_id}/scans/{scan_id}/codeguard/iac")
def iac_inventory(project_id: str, scan_id: str, repo: Repository, kind: Annotated[str, Query(pattern=r"^(|kubernetes|terraform|cloudformation)$")] = "",
                  q: Annotated[str, Query(max_length=100)] = "") -> dict[str, Any]:
    """Infrastructure files the IaC engine recognised, the resources found in them and the files it could not analyse."""
    _codeguard_scan(repo, project_id, scan_id)
    data = _read(repo, project_id, scan_id, "codeguard_iac.json")
    res = [r for r in data.get("resources", []) if (not kind or r["kind"] == kind) and (not q or q.lower() in f"{r['type']} {r['name']}".lower())]
    files = [f for f in data.get("files", []) if not kind or f["kind"] == kind]
    return {"scan_id": scan_id, "summary": data.get("summary", {}), "total": len(res), "resources": res[:2000], "truncated": len(res) > 2000,
            "files": files, "limitations": IAC_LIMITATIONS}


# ------------------------------------------------------------------------------------- containers

CONTAINER_LIMITATIONS = [
    "Dockerfiles and Compose files are analysed as text/structure only. No image is built, pulled, unpacked or scanned, so vulnerabilities in a base image or in the packages installed in it are NOT detected.",
    "Base-image findings are limited to a dated snapshot of end-of-life releases; a base image can also be insecure without being listed.",
    "Build arguments and ${VAR} values are resolved only from simple ARG defaults; a build context or Dockerfile chosen in Compose, CI or on the command line is not followed.",
    "Template syntax, Podman Quadlets and BuildKit frontends other than Dockerfile are not analysed; Kubernetes manifests are covered by the Infrastructure tab.",
]


@router.get("/projects/{project_id}/scans/{scan_id}/codeguard/containers")
def container_inventory(project_id: str, scan_id: str, repo: Repository) -> dict[str, Any]:
    """Dockerfile stages (base image, pinning, final user, exposed ports) and Compose services found in a scan."""
    _codeguard_scan(repo, project_id, scan_id)
    data = _read(repo, project_id, scan_id, "codeguard_containers.json")
    return {"scan_id": scan_id, "summary": data.get("summary", {}), "images": data.get("images", []), "services": data.get("services", []),
            "files": data.get("files", []), "limitations": CONTAINER_LIMITATIONS}



# ------------------------------------------------------------------------------------------- API contract

CONTRACT_LIMITATIONS = [
    "OpenAPI 3.0/3.1 and Swagger 2.0 documents are read as data (JSON or safe YAML). Nothing is sent to a running service, so the contract is a claim about the API, not evidence of how it behaves.",
    "Drift compares method and path with the routes found in source code. Routes registered dynamically, by unsupported frameworks or by a gateway are not seen, and a generated, stale or partial document produces differences that are not defects.",
    "A document that matches none of the routes found in code is assumed to describe another service and is excluded from drift analysis; it is still checked on its own.",
    "Remote $ref targets are never fetched, and schemas are inspected to a bounded depth. Line numbers in a document are found by searching for the path key and can be approximate.",
    "Authentication in the code column means a control was found in this repository; a gateway or proxy that enforces it elsewhere is invisible.",
]


@router.get("/projects/{project_id}/scans/{scan_id}/codeguard/contract")
def contract_inventory(project_id: str, scan_id: str, repo: Repository, state: Annotated[str, Query(pattern=r"^(|matched|not_found_in_code|not_assessed)$")] = "",
                       q: Annotated[str, Query(max_length=100)] = "") -> dict[str, Any]:
    """API documents found in a scan, each documented operation with its match in code, and routes missing from the contract."""
    _codeguard_scan(repo, project_id, scan_id)
    data = _read(repo, project_id, scan_id, "codeguard_contract.json")
    ops = [o for o in data.get("operations", []) if (not state or o["state"] == state) and (not q or q.lower() in f"{o['method']} {o['path']}".lower())]
    return {"scan_id": scan_id, "summary": data.get("summary", {}), "specs": data.get("specs", []), "total": len(ops), "operations": ops[:2000],
            "truncated": len(ops) > 2000, "undocumented": data.get("undocumented", []), "files": data.get("files", []), "limitations": CONTRACT_LIMITATIONS}


# ------------------------------------------------------------------------------------- business logic


@router.get("/projects/{project_id}/scans/{scan_id}/codeguard/business-logic")
def business_logic_inventory(project_id: str, scan_id: str, repo: Repository,
                             category: Annotated[str, Query(pattern=r"^(|order|payment|wallet|coupon|stock)$")] = "",
                             with_findings: bool = False) -> dict[str, Any]:
    """Functions recognised as business flows (order, payment, wallet, coupon, stock), the controls seen in each, and finding counts."""
    _codeguard_scan(repo, project_id, scan_id)
    data = _read(repo, project_id, scan_id, "codeguard_business_logic.json")
    flows = [f for f in data.get("flows", []) if (not category or category in f.get("categories", [])) and (not with_findings or f.get("findings"))]
    return {"scan_id": scan_id, "summary": data.get("summary", {}), "total": len(flows), "flows": flows[:2000], "truncated": len(flows) > 2000,
            "limitations": data.get("limitations") or logic.LIMITATIONS}


# ------------------------------------------------------------------------------------- remediation

REMEDIATION_LIMITATIONS = [
    "Suggestions only: nothing is written to the scanned source. Apply a diff yourself (for example with `git apply`) and run your tests.",
    "Only a few rules have an automatic fix (disabled TLS verification, unsafe yaml.load, debug mode, privileged container settings), each a single-token change. Everything that needs a design decision, including secrets, injection, authorization and dependency upgrades, is guidance only.",
    "A patch is offered only when it was validated: the built-in rules reproduce the finding on the current file, the patch removes it, no new finding appears in that file, and Python/YAML still parses. That checks one file; callers, tests, other engines and run-time behaviour are not checked.",
    "The source must still be available and unchanged since the scan: scans of a Git URL (the clone is not kept) or of a file that has changed cannot be patched. Rescan first.",
    "A finding that disappears after a fix is confirmed only by a new scan.",
]
MAX_SOURCE_FILE = 1_500_000
MAX_SUGGESTIONS = 200


def _source_root(repo: StorageRepository, project_id: str, summary: dict[str, Any]) -> tuple[Path | None, str]:
    src = summary.get("source") or {}
    kind = src.get("kind")
    try:
        if kind == "upload":
            return repo.source_upload_tree(project_id, str(src.get("upload_id", ""))), ""
        if kind == "local_path":
            project = repo.get_project(project_id)
            root = Path(project.repository_path) if project.repository_path else None
            if root is None or str(root) != str(src.get("path", "")):
                return None, "the project's repository path is not the one that was scanned"
            return (root, "") if root.is_dir() else (None, "the scanned directory no longer exists")
    except (StorageError, RecordNotFoundError):
        return None, "the scanned source is no longer available"
    return None, "this scan was of a Git URL; the clone is not kept, so the files cannot be patched here"


def _read_source(root: Path, rel: str) -> str:
    """Read one file of the scanned tree, refusing anything that is not a plain file inside it."""
    if not rel or rel.startswith(("/", "\\")) or ".." in rel.replace("\\", "/").split("/"):
        raise remediate.Unavailable("the finding path is not a relative path inside the source")
    target = root / rel
    try:
        if is_link_like(target) or not target.is_file() or not target.resolve().is_relative_to(root.resolve()):
            raise remediate.Unavailable("the file is missing or is not a regular file inside the source")
        if target.stat().st_size > MAX_SOURCE_FILE:
            raise remediate.Unavailable("the file is too large to patch here")
        return target.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        raise remediate.Unavailable("the file is not valid UTF-8") from exc
    except OSError as exc:
        raise remediate.Unavailable("the file could not be read") from exc


@router.get("/projects/{project_id}/scans/{scan_id}/codeguard/remediation")
def remediation(project_id: str, scan_id: str, repo: Repository) -> dict[str, Any]:
    """Validated, single-token patch suggestions for findings whose rule has a safe automatic fix."""
    _codeguard_scan(repo, project_id, scan_id)
    findings = _read(repo, project_id, scan_id, "codeguard_findings.json").get("findings", [])
    summary = _read(repo, project_id, scan_id, "codeguard_summary.json", required=False)
    candidates = [f for f in findings if f.get("rule_id") in remediate.FIXERS]
    root, why_not = _source_root(repo, project_id, summary)
    suggestions: list[dict[str, Any]] = []
    unavailable: list[dict[str, Any]] = []
    cache: dict[str, str | remediate.Unavailable] = {}
    for f in candidates[:MAX_SUGGESTIONS]:
        base = {k: f.get(k) for k in ("fingerprint", "rule_id", "title", "severity", "path", "line")}
        if root is None:
            unavailable.append({**base, "reason": why_not})
            continue
        path = str(f.get("path", ""))
        if path not in cache:
            try:
                cache[path] = _read_source(root, path)
            except remediate.Unavailable as exc:
                cache[path] = exc
        text = cache[path]
        if isinstance(text, remediate.Unavailable):
            unavailable.append({**base, "reason": str(text)})
            continue
        try:
            suggestions.append(remediate.suggest(f, text).as_dict())
        except remediate.Unavailable as exc:
            unavailable.append({**base, "reason": str(exc)})
    return {"scan_id": scan_id, "summary": {"findings": len(findings), "with_automatic_fix_rule": len(candidates), "suggestions": len(suggestions),
                                            "not_available": len(unavailable), "truncated": len(candidates) > MAX_SUGGESTIONS},
            "suggestions": suggestions, "unavailable": unavailable, "limitations": REMEDIATION_LIMITATIONS}
