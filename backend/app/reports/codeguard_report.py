"""Dedicated CodeGuard report: one scan's evidence in HTML, PDF, JSON and CSV.

The snapshot is built once from the scan's own outputs (`codeguard_*.json`) and joined to the
*current* analyst triage by fingerprint, then every renderer consumes that same snapshot, so the
formats can never disagree about which findings they list.

Honesty rules, enforced here rather than left to the reader:
  * a partial or failed analysis is the first thing the report says, with the failed engines named;
  * a missing optional input (API inventory, coverage) is stated as unavailable, never shown as empty;
  * findings analysts marked false-positive are excluded by default and the exclusion is counted;
  * the report records the sha256 of the scan outputs it was built from;
  * all free text is redacted a second time and HTML-escaped; CSV cells are formula-neutralised.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html import escape as _e
from typing import Any

from fpdf import XPos, YPos

from app.core.redaction import redact_text
from app.models.common import AnalystStatus
from app.models.finding import Finding
from app.reports.exports import _csv_safe
from app.reports.html_render import _STYLE, blk, sev_bar
from app.reports.pdf_render import ReportPDF, _ascii_safe, _h2, _p, _table
from app.storage.errors import StorageError
from app.storage.repository import StorageRepository

SCHEMA = "kavach-codeguard-report/1"
GENERATOR = "codeguard-report 1.0.0"
SEVERITIES = ("critical", "high", "medium", "low", "informational")
OUTPUTS = (
    "codeguard_summary.json",
    "codeguard_findings.json",
    "codeguard_api_inventory.json",
    "codeguard_coverage.json",
)
MAX_FINDINGS = 3000
MAX_ENDPOINTS = 2000


class ReportInputError(ValueError):
    """The scan has no usable CodeGuard results to report on."""


@dataclass
class ReportOptions:
    title: str = "CodeGuard Source Code Security Report"
    classification_label: str = "CONFIDENTIAL"
    min_severity: str = "informational"  # include this severity and worse
    statuses: set[str] | None = None  # None = every status except false_positive
    include_code: bool = True
    group_repeated: bool = True  # HTML/PDF only: fold repeats of one rule into a single entry with a location table
    group_min: int = 4


@dataclass
class ReportFinding:
    evidence: dict[str, Any]
    status: str
    finding_id: str


@dataclass
class CodeGuardReport:
    options: ReportOptions
    generated_at: datetime
    project: dict[str, str]
    scan: dict[str, Any]
    summary: dict[str, Any]
    findings: list[ReportFinding]
    endpoints: list[dict[str, Any]] | None
    coverage: dict[str, Any] | None
    excluded: dict[str, int]
    counts: dict[str, dict[str, int]]
    notes: list[str] = field(default_factory=list)
    input_sha256: dict[str, str] = field(default_factory=dict)

    @property
    def complete(self) -> bool:
        return self.summary.get("completeness") == "complete" and not self.notes


def _r(value: object, limit: int = 4000) -> str:
    return redact_text(str(value), max_chars=limit)


def _read(
    repo: StorageRepository, project_id: str, scan_id: str, name: str
) -> tuple[Any | None, str]:
    """(parsed json, sha256) or (None, '') when the file is missing/unreadable/invalid."""
    try:
        raw = repo.read_scan_output(project_id, scan_id, name)
        return json.loads(raw), hashlib.sha256(raw).hexdigest()
    except (StorageError, ValueError, UnicodeDecodeError):
        return None, ""


def _triage_index(repo: StorageRepository, project_id: str) -> dict[str, Finding]:
    """fingerprint -> canonical finding, for the project's CodeGuard findings."""
    index: dict[str, Finding] = {}
    offset = 0
    for _ in range(100):
        page = repo.list_findings(project_id, offset=offset, limit=200)
        for f in page.items:
            if f.fingerprint:
                index[f.fingerprint] = f
        offset += 200
        if offset >= page.total:
            break
    return index


def _source_label(source: Any, fallback: str) -> str:
    """What was actually scanned, taken from the scan's own record when it has one."""
    if not isinstance(source, dict):
        return fallback
    kind = source.get("kind")
    if kind == "upload":
        return f"uploaded archive {source.get('filename', '')} (sha256 {str(source.get('sha256', ''))[:12]})"
    if kind == "git_url":
        return f"{source.get('url', '')} @ {source.get('ref', '')}"
    return str(source.get("path") or fallback)


def build_report(
    repo: StorageRepository, project_id: str, scan_id: str, options: ReportOptions
) -> CodeGuardReport:
    project = repo.get_project(project_id)
    scan = repo.get_scan(project_id, scan_id)
    if scan.module.value != "codeguard":
        raise ReportInputError("This scan is not a CodeGuard scan")
    summary, summary_sha = _read(repo, project_id, scan_id, "codeguard_summary.json")
    findings_doc, findings_sha = _read(repo, project_id, scan_id, "codeguard_findings.json")
    if not isinstance(summary, dict) or not isinstance(findings_doc, dict):
        raise ReportInputError(
            "This scan has no readable CodeGuard results (it may still be running, or it stopped before writing them)"
        )
    api_doc, api_sha = _read(repo, project_id, scan_id, "codeguard_api_inventory.json")
    cov_doc, cov_sha = _read(repo, project_id, scan_id, "codeguard_coverage.json")
    notes: list[str] = []
    endpoints = api_doc.get("endpoints") if isinstance(api_doc, dict) else None
    if not isinstance(endpoints, list):
        endpoints = None
        notes.append(
            "The API inventory output is missing or unreadable, so the API section is unavailable (not empty)."
        )
    coverage = cov_doc if isinstance(cov_doc, dict) else None
    if coverage is None:
        notes.append(
            "The coverage output is missing or unreadable, so language coverage is unavailable."
        )
    raw_findings = findings_doc.get("findings")
    if not isinstance(raw_findings, list):
        raise ReportInputError("The findings output is malformed")
    truncated = len(raw_findings) > MAX_FINDINGS
    if truncated:
        notes.append(
            f"The scan produced more than {MAX_FINDINGS} findings; only the first {MAX_FINDINGS} are in this report."
        )

    triage = _triage_index(repo, project_id)
    wanted = (
        options.statuses
        if options.statuses is not None
        else {s.value for s in AnalystStatus} - {"false_positive"}
    )
    floor = SEVERITIES.index(options.min_severity)
    excluded = {"false_positive_or_status": 0, "below_severity": 0}
    kept: list[ReportFinding] = []
    for ev in raw_findings[:MAX_FINDINGS]:
        if not isinstance(ev, dict) or "fingerprint" not in ev:
            continue
        canon = triage.get(
            hashlib.sha256(f"{project_id}|codeguard|{ev['fingerprint']}".encode()).hexdigest()
        )
        status = canon.analyst_status.value if canon else "unknown"
        # a finding with no canonical record (deleted since the scan) is kept unless the caller listed statuses without "unknown"
        allowed = (
            status in wanted
            if canon
            else (options.statuses is None or "unknown" in options.statuses)
        )
        if not allowed:
            excluded["false_positive_or_status"] += 1
            continue
        if ev.get("severity") in SEVERITIES and SEVERITIES.index(str(ev["severity"])) > floor:
            excluded["below_severity"] += 1
            continue
        kept.append(ReportFinding(ev, status, canon.finding_id if canon else ""))
    kept.sort(
        key=lambda x: (
            SEVERITIES.index(x.evidence["severity"])
            if x.evidence.get("severity") in SEVERITIES
            else 9,
            str(x.evidence.get("path", "")),
            int(x.evidence.get("line") or 0),
        )
    )

    counts: dict[str, dict[str, int]] = {
        "severity": dict.fromkeys(SEVERITIES, 0),
        "status": {},
        "engine": {},
        "cwe": {},
    }
    for rf in kept:
        sev = str(rf.evidence.get("severity", "informational"))
        counts["severity"][sev] = counts["severity"].get(sev, 0) + 1
        counts["status"][rf.status] = counts["status"].get(rf.status, 0) + 1
        eng = str(rf.evidence.get("engine", "unknown"))
        counts["engine"][eng] = counts["engine"].get(eng, 0) + 1
        for c in rf.evidence.get("cwe") or []:
            counts["cwe"][f"CWE-{c}"] = counts["cwe"].get(f"CWE-{c}", 0) + 1

    repository = _source_label(
        summary.get("source"), project.repository_url or project.repository_path or ""
    )
    return CodeGuardReport(
        options=options,
        generated_at=datetime.now(UTC),
        project={
            "name": project.name,
            "client": project.client_name,
            "repository": _r(repository, 500),
        },
        scan={
            "scan_id": scan.scan_id,
            "state": scan.state.value,
            "started_at": scan.started_at.isoformat() if scan.started_at else "",
            "finished_at": scan.finished_at.isoformat() if scan.finished_at else "",
            "warnings": [_r(w, 500) for w in scan.warnings[:50]],
            "errors": [_r(w, 500) for w in scan.errors[:20]],
        },
        summary=summary,
        findings=kept,
        endpoints=endpoints[:MAX_ENDPOINTS] if endpoints is not None else None,
        coverage=coverage,
        excluded=excluded,
        counts=counts,
        notes=notes,
        input_sha256={
            n: h
            for n, h in zip(OUTPUTS, (summary_sha, findings_sha, api_sha, cov_sha), strict=True)
            if h
        },
    )


# ------------------------------------------------------------------ shared wording


@dataclass
class FindingGroup:
    """Findings of one rule and severity that differ only by location (153 `GET /x/{id}` without an ownership check)."""

    lead: ReportFinding
    members: list[ReportFinding]


def group_findings(findings: list[ReportFinding], min_size: int = 4) -> list[ReportFinding | FindingGroup]:
    """Fold repeats of one rule into a group, keeping first-seen order.

    Only findings with a short trace (at most two steps) are grouped: a data-flow finding's path is its evidence, so
    injection-style findings always stay individual. JSON and CSV never group; they are the complete record."""
    buckets: dict[tuple[str, str, str, str], list[ReportFinding]] = {}
    for rf in findings:
        e = rf.evidence
        if len(e.get("trace") or []) <= 2:
            buckets.setdefault((e.get("rule_id", ""), e.get("severity", ""), e.get("engine", ""), e.get("title", "")), []).append(rf)
    big = {k for k, v in buckets.items() if len(v) >= max(2, min_size)}
    out: list[ReportFinding | FindingGroup] = []
    done: set[tuple[str, str, str, str]] = set()
    for rf in findings:
        e = rf.evidence
        key = (e.get("rule_id", ""), e.get("severity", ""), e.get("engine", ""), e.get("title", ""))
        if key not in big:
            out.append(rf)
        elif key not in done:
            done.add(key)
            out.append(FindingGroup(rf, buckets[key]))
    return out


def _entries(rep: CodeGuardReport) -> list[ReportFinding | FindingGroup]:
    return group_findings(rep.findings, rep.options.group_min) if rep.options.group_repeated else list(rep.findings)


def headline(rep: CodeGuardReport) -> str:
    s = rep.summary
    if s.get("completeness") == "complete":
        base = "All selected analysis engines completed."
    else:
        failed = s.get("failed_engines") or []
        base = (
            "Partial analysis: "
            + (
                f"these engines did not complete: {', '.join(failed)}. "
                if failed
                else "some engines or inputs were skipped. "
            )
            + "Absence of findings in the affected areas means nothing."
        )
    if s.get("custom_rules_error"):
        base += " Custom rules could not be loaded and were NOT applied."
    return base


def _finding_dict(rf: ReportFinding, include_code: bool) -> dict[str, Any]:
    e = rf.evidence
    out: dict[str, Any] = {
        "finding_id": rf.finding_id,
        "status": rf.status,
        "fingerprint": e.get("fingerprint", ""),
        "rule_id": e.get("rule_id", ""),
        "engine": e.get("engine", ""),
        "title": _r(e.get("title", ""), 300),
        "message": _r(e.get("message", "")),
        "severity": e.get("severity", ""),
        "confidence": e.get("confidence", ""),
        "path": _r(e.get("path", ""), 500),
        "line": e.get("line", 0),
        "cwe": e.get("cwe", []),
        "owasp": e.get("owasp", []),
        "impact": _r(e.get("impact", "")),
        "explanation": _r(e.get("explanation", "")),
        "remediation": _r(e.get("remediation", "")),
        "trace": [
            {
                "path": _r(t.get("path", ""), 500),
                "line": t.get("line", 0),
                "kind": t.get("kind", ""),
                "description": _r(t.get("description", ""), 500),
                "code": _r(t.get("code", ""), 500) if include_code else "",
            }
            for t in (e.get("trace") or [])
            if isinstance(t, dict)
        ],
    }
    if include_code:
        out["code"] = _r(e.get("code", ""), 1000)
        out["secure_example"] = _r(e.get("secure_example", ""), 1000)
    return out


# ------------------------------------------------------------------ JSON / CSV


def to_json(rep: CodeGuardReport) -> bytes:
    s = rep.summary
    api_counts: dict[str, dict[str, int]] | None = None
    if rep.endpoints is not None:
        api_counts = {"auth": {}, "authz": {}}
        for ep in rep.endpoints:
            for key in ("auth", "authz"):
                v = str(ep.get(key, "unknown"))
                api_counts[key][v] = api_counts[key].get(v, 0) + 1
    doc = {
        "schema": SCHEMA,
        "generator": GENERATOR,
        "generated_at": rep.generated_at.isoformat(),
        "title": rep.options.title,
        "classification": rep.options.classification_label,
        "project": rep.project,
        "scan": {
            **rep.scan,
            "engine_version": s.get("engine_version"),
            "rule_catalog": s.get("rule_catalog"),
            "custom_rules": s.get("custom_rules", []),
            "exclusions": s.get("exclusions", []),
            "disabled_rules": s.get("disabled_rules", []),
        },
        "completeness": {
            "status": s.get("completeness"),
            "failed_engines": s.get("failed_engines", []),
            "custom_rules_error": s.get("custom_rules_error", ""),
            "report_notes": rep.notes,
            "headline": headline(rep),
        },
        "engines": s.get("engines", []),
        "summary": {
            "findings_in_scan": s.get("findings_total"),
            "findings_in_report": len(rep.findings),
            "excluded": rep.excluded,
            "by_severity": rep.counts["severity"],
            "by_status": rep.counts["status"],
            "by_engine": rep.counts["engine"],
            "by_cwe": rep.counts["cwe"],
        },
        "filters": {
            "min_severity": rep.options.min_severity,
            "statuses": sorted(rep.options.statuses)
            if rep.options.statuses
            else "all except false_positive",
            "include_code": rep.options.include_code,
        },
        "findings": [_finding_dict(f, rep.options.include_code) for f in rep.findings],
        "api_inventory": {
            "available": rep.endpoints is not None,
            "counts": api_counts,
            "endpoints": rep.endpoints or [],
        },
        "coverage": rep.coverage,
        "suppressed": s.get("suppressed", []),
        "limitations": s.get("limitations", []),
        "input_sha256": rep.input_sha256,
    }
    return json.dumps(doc, indent=2, ensure_ascii=False, default=str).encode("utf-8")


CSV_COLUMNS = [
    "severity",
    "confidence",
    "status",
    "rule_id",
    "engine",
    "title",
    "path",
    "line",
    "cwe",
    "owasp",
    "fingerprint",
    "finding_id",
    "remediation",
]


def to_csv(rep: CodeGuardReport) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(CSV_COLUMNS)
    for rf in rep.findings:
        d = _finding_dict(rf, False)
        w.writerow(
            [
                _csv_safe(x)
                for x in (
                    d["severity"],
                    d["confidence"],
                    d["status"],
                    d["rule_id"],
                    d["engine"],
                    d["title"],
                    d["path"],
                    d["line"],
                    "; ".join(f"CWE-{c}" for c in d["cwe"]),
                    "; ".join(d["owasp"]),
                    d["fingerprint"],
                    d["finding_id"],
                    d["remediation"],
                )
            ]
        )
    return buf.getvalue().encode("utf-8")


# ------------------------------------------------------------------ HTML

_EXTRA_STYLE = """
.banner { padding: 0.75rem 1rem; border-left: 6px solid #2e7d32; background: #eef7ee; margin: 1rem 0; }
.banner.partial { border-color: #b00020; background: #fdecee; font-weight: 600; }
.trace li { margin: 0.25rem 0; } .trace code, .code { font-family: ui-monospace, Consolas, monospace; font-size: 0.85em; }
.code { display: block; background: #f6f6f6; padding: 0.4rem 0.6rem; white-space: pre-wrap; overflow-wrap: anywhere; }
"""


def _table_html(headers: list[str], rows: list[list[str]], label: str) -> str:
    head = "".join(f"<th scope='col'>{_e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{_e(str(c))}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table aria-label='{_e(label)}'><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _finding_html(rf: ReportFinding, include_code: bool) -> str:
    d = _finding_dict(rf, include_code)
    trace = ""
    if d["trace"]:
        items = "".join(
            f"<li><strong>{_e(t['kind'])}</strong> <code>{_e(t['path'])}:{_e(str(t['line']))}</code> — {_e(t['description'])}"
            + (f"<span class='code'>{_e(t['code'])}</span>" if t["code"] else "")
            + "</li>"
            for t in d["trace"]
        )
        trace = f"<h4>Data-flow trace (source → sink)</h4><ol class='trace'>{items}</ol>"
    refs = ", ".join([*(f"CWE-{c}" for c in d["cwe"]), *d["owasp"]])
    sev = _e(str(d["severity"]))
    issue = blk(
        "issue",
        "Issue",
        f"<p>{_e(d['message'])}</p>"
        + (f"<p><strong>Impact:</strong> {_e(d['impact'])}</p>" if d["impact"] else ""),
    )
    ev = f"<p>Location: <code>{_e(d['path'])}:{_e(str(d['line']))}</code></p>"
    if include_code and d.get("code"):
        ev += f"<span class='code'>{_e(d['code'])}</span>"
    ev += trace
    evidence = blk("evidence", "Evidence", ev)
    sol = f"<p>{_e(d['remediation'])}</p>" if d["remediation"] else "<p class='muted'>No remediation guidance recorded for this rule.</p>"
    if include_code and d.get("secure_example"):
        sol += f"<span class='code'>{_e(d['secure_example'])}</span>"
    solution = blk("solution", "Solution", sol)
    return (
        f"<article class='finding f-{sev}'><h3><span class='badge sev-{sev}'>{sev.upper()}</span> {_e(d['title'])}</h3>"
        f"<p class='meta'>{_e(d['rule_id'])} · {_e(d['engine'])} · confidence {_e(str(d['confidence']))} · status {_e(d['status'])}</p>"
        + issue
        + evidence
        + solution
        + (blk("ref", "Classification", f"<p>{_e(refs)}</p>") if refs else "")
        + f"<p class='muted'>fingerprint {_e(str(d['fingerprint'])[:16])}</p></article>"
    )


def _grouping_note(rep: CodeGuardReport) -> str:
    n = len(_entries(rep))
    if n == len(rep.findings):
        return ""
    return (f"<p class='muted'>{len(rep.findings)} findings are shown as {n} entries: repeats of one rule are grouped with a "
            f"location table. The JSON and CSV exports list every finding.</p>")


def _group_html(g: FindingGroup, include_code: bool) -> str:
    d = _finding_dict(g.lead, include_code)
    sev = _e(str(d["severity"]))
    refs = ", ".join([*(f"CWE-{c}" for c in d["cwe"]), *d["owasp"]])
    rows = [
        [f"{_finding_dict(m, False)['path']}:{_finding_dict(m, False)['line']}", _r(m.evidence.get("message", ""), 220), m.status]
        for m in g.members
    ]
    body = blk(
        "issue",
        "Issue",
        f"<p>{_e(d['explanation'] or d['message'])}</p>"
        + (f"<p><strong>Impact:</strong> {_e(d['impact'])}</p>" if d["impact"] else ""),
    )
    body += blk("evidence", f"Locations ({len(g.members)})", _table_html(["Location", "Detail", "Status"], rows, "Grouped locations"))
    sol = f"<p>{_e(d['remediation'])}</p>" if d["remediation"] else ""
    if include_code and d.get("secure_example"):
        sol += f"<span class='code'>{_e(d['secure_example'])}</span>"
    if sol:
        body += blk("solution", "Solution", sol)
    if refs:
        body += blk("ref", "Classification", f"<p>{_e(refs)}</p>")
    return (
        f"<article class='finding f-{sev}'><h3><span class='badge sev-{sev}'>{sev.upper()}</span> {_e(d['title'])} "
        f"<span class='muted'>(&times;{len(g.members)})</span></h3>"
        f"<p class='meta'>{_e(d['rule_id'])} · {_e(d['engine'])} · {len(g.members)} locations grouped; "
        f"every one is listed in the JSON and CSV exports</p>{body}</article>"
    )


def render_html(rep: CodeGuardReport) -> str:
    s = rep.summary
    partial = not rep.complete
    sev_rows = [[k, str(rep.counts["severity"].get(k, 0))] for k in SEVERITIES]
    parts = [
        f"<section><h2>Executive summary</h2><div class='banner{' partial' if partial else ''}' role='status'>{_e(headline(rep))}</div>",
        f"<p>The scan found {_e(str(s.get('findings_total', 0)))} issue(s); this report lists {len(rep.findings)} after the selected filters "
        f"({_e(str(rep.excluded['false_positive_or_status']))} excluded by analyst status, {_e(str(rep.excluded['below_severity']))} below the severity threshold).</p>",
        sev_bar(rep.counts["severity"], list(SEVERITIES)),
        _table_html(["Severity", "Findings"], sev_rows, "Findings by severity"),
        "<p>This report does not claim the repository is secure. It reflects only what the listed engines could determine statically.</p></section>",
    ]
    for n in rep.notes:
        parts.append(f"<p class='banner partial'>{_e(n)}</p>")
    parts.append(
        "<section><h2>Scan and engines</h2>"
        + _table_html(
            ["Engine", "Status", "Findings", "Files", "Detail"],
            [
                [
                    e.get("name", ""),
                    e.get("status", ""),
                    str(e.get("findings", 0)),
                    str(e.get("files_analyzed", 0)),
                    _r(e.get("error") or "; ".join(e.get("warnings", [])[:3]) or "—", 300),
                ]
                for e in s.get("engines", [])
            ],
            "Engines",
        )
        + f"<p class='muted'>Scan {_e(rep.scan['scan_id'])} · {_e(rep.scan['state'])} · finished {_e(rep.scan['finished_at'] or 'n/a')} · "
        f"engine {_e(str(s.get('engine_version')))} · rules {_e(str(s.get('rule_catalog')))} · {_e(str(s.get('rules_enabled', '?')))} rules enabled"
        + (
            f" · custom: {_e(', '.join(f'{c["id"]} v{c["version"]}' for c in s['custom_rules']))}"
            if s.get("custom_rules")
            else ""
        )
        + "</p></section>"
    )
    parts.append(
        "<section><h2>Findings</h2>"
        + (
            _grouping_note(rep)
            + "".join(
                _group_html(f, rep.options.include_code) if isinstance(f, FindingGroup) else _finding_html(f, rep.options.include_code)
                for f in _entries(rep)
            )
            or "<p>No findings match the selected filters.</p>"
        )
        + "</section>"
    )
    if rep.endpoints is not None:
        parts.append(
            "<section><h2>API inventory</h2><p class='muted'>Authentication and authorization reflect only controls visible in the repository; "
            "“none-detected” is not proof of absence.</p>"
            + _table_html(
                ["Method", "Path", "Framework", "Authentication", "Authorization", "Location"],
                [
                    [
                        ep.get("method", ""),
                        _r(ep.get("path", ""), 300),
                        ep.get("framework", ""),
                        ep.get("auth", ""),
                        ep.get("authz", ""),
                        f"{_r(ep.get('file', ''), 300)}:{ep.get('line', '')}",
                    ]
                    for ep in rep.endpoints
                ],
                "API inventory",
            )
            + "</section>"
        )
    if rep.coverage is not None:
        c = rep.coverage
        parts.append(
            "<section><h2>Coverage</h2>"
            + f"<p>{_e(str(c.get('analyzed_files', 0)))} file(s) analysed."
            + (
                " <strong>The repository exceeded a size or file-count cap; analysis is partial.</strong>"
                if c.get("truncated")
                else ""
            )
            + "</p>"
            + _table_html(
                ["Language", "Files", "Lines", "Share %", "Frameworks"],
                [
                    [
                        k,
                        str(v.get("files", 0)),
                        str(v.get("lines", 0)),
                        str(v.get("share_pct", 0)),
                        ", ".join(v.get("frameworks", [])),
                    ]
                    for k, v in (c.get("languages") or {}).items()
                ],
                "Languages",
            )
            + (
                f"<p>Not analysed (unsupported languages): {_e(', '.join(f'{k} ({n})' for k, n in c['unsupported_source_files'].items()))}.</p>"
                if c.get("unsupported_source_files")
                else ""
            )
            + "</section>"
        )
    if s.get("suppressed"):
        parts.append(
            "<section><h2>Suppressed in source</h2>"
            + _table_html(
                ["Rule", "Location", "Reason"],
                [
                    [
                        x.get("rule_id", ""),
                        f"{x.get('path', '')}:{x.get('line', '')}",
                        _r(x.get("reason", ""), 300),
                    ]
                    for x in s["suppressed"]
                ],
                "Suppressed findings",
            )
            + "</section>"
        )
    lims = [*s.get("limitations", []), *rep.scan["warnings"]]
    parts.append(
        "<section><h2>Limitations and warnings</h2><ul>"
        + "".join(f"<li>{_e(_r(x, 600))}</li>" for x in lims)
        + "</ul></section>"
    )
    parts.append(
        "<section><h2>Appendix: provenance</h2>"
        + _table_html(
            ["Scan output", "sha256"], [[k, v] for k, v in rep.input_sha256.items()], "Input hashes"
        )
        + f"<p class='muted'>Generated {_e(rep.generated_at.isoformat())} by {_e(GENERATOR)}. Hashes identify the exact scan outputs this report was built from.</p></section>"
    )
    cover = (
        f"<header class='cover'><span class='classification'>{_e(rep.options.classification_label)}</span><h1>{_e(rep.options.title)}</h1>"
        f"<p>{_e(rep.project['client'])} — {_e(rep.project['name'])}</p><p class='muted'>{_e(rep.project['repository'])}</p></header>"
    )
    return (
        f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'>"
        f"<title>{_e(rep.options.title)} — {_e(rep.project['name'])}</title><style>{_STYLE}{_EXTRA_STYLE}</style></head><body>{cover}<main>"
        f"{''.join(parts)}</main><footer class='page-footer'>{_e(rep.options.classification_label)} — do not distribute outside the authorized recipients.</footer></body></html>"
    )


# ------------------------------------------------------------------ PDF


def render_pdf(rep: CodeGuardReport) -> bytes:
    s = rep.summary
    pdf = ReportPDF(rep.options.title, rep.options.classification_label)
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 20)
    pdf.ln(40)
    pdf.cell(
        0,
        12,
        _ascii_safe(rep.options.classification_label),
        align="C",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_font("Helvetica", "B", 18)
    pdf.multi_cell(
        0, 10, _ascii_safe(rep.options.title), align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT
    )
    pdf.set_font("Helvetica", size=12)
    pdf.cell(
        0,
        8,
        _ascii_safe(f"{rep.project['client']} - {rep.project['name']}"),
        align="C",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_font("Helvetica", "I", 10)
    pdf.cell(
        0,
        8,
        _ascii_safe(f"Generated {rep.generated_at.isoformat()}"),
        align="C",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )

    pdf.add_page()
    _h2(pdf, "Executive summary")
    pdf.set_font("Helvetica", "B", 10)
    _p(pdf, headline(rep))
    pdf.set_font("Helvetica", size=10)
    for n in rep.notes:
        _p(pdf, n)
    _p(
        pdf,
        f"The scan found {s.get('findings_total', 0)} issue(s); this report lists {len(rep.findings)} after the selected filters "
        f"({rep.excluded['false_positive_or_status']} excluded by analyst status, {rep.excluded['below_severity']} below the severity threshold).",
    )
    _table(
        pdf,
        ["Severity", "Count"],
        [[k, str(rep.counts["severity"].get(k, 0))] for k in SEVERITIES],
        [60, 30],
    )
    _p(
        pdf,
        "This report does not claim the repository is secure. It reflects only what the listed engines could determine statically.",
    )

    _h2(pdf, "Scan and engines")
    _p(
        pdf,
        f"Scan {rep.scan['scan_id']} - {rep.scan['state']} - engine {s.get('engine_version')} - rules {s.get('rule_catalog')}",
    )
    _table(
        pdf,
        ["Engine", "Status", "Findings", "Files"],
        [
            [
                str(e.get("name", "")),
                str(e.get("status", "")),
                str(e.get("findings", 0)),
                str(e.get("files_analyzed", 0)),
            ]
            for e in s.get("engines", [])
        ],
        [55, 35, 30, 30],
    )

    _h2(pdf, "Findings")
    if not rep.findings:
        _p(pdf, "No findings match the selected filters.")
    for entry in _entries(rep):
        if isinstance(entry, FindingGroup):
            g = _finding_dict(entry.lead, False)
            pdf.set_font("Helvetica", "B", 10)
            pdf.multi_cell(
                0, 5.5, _ascii_safe(f"[{str(g['severity']).upper()}] {g['title']} (x{len(entry.members)})"),
                new_x=XPos.LMARGIN, new_y=YPos.NEXT,
            )
            pdf.set_font("Helvetica", size=9)
            _p(pdf, f"{g['rule_id']} | {g['engine']} | {len(entry.members)} locations grouped (all listed in the JSON/CSV exports)")
            _p(pdf, g["explanation"] or g["message"])
            for m in entry.members:
                md = _finding_dict(m, False)
                _p(pdf, f"  - {md['path']}:{md['line']} [{m.status}]")
            if g["remediation"]:
                _p(pdf, f"Remediation: {g['remediation']}")
            pdf.ln(2)
            continue
        rf = entry
        d = _finding_dict(rf, rep.options.include_code)
        pdf.set_font("Helvetica", "B", 10)
        pdf.multi_cell(
            0,
            5.5,
            _ascii_safe(f"[{str(d['severity']).upper()}] {d['title']}"),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        pdf.set_font("Helvetica", size=9)
        _p(
            pdf,
            f"{d['rule_id']} | {d['engine']} | confidence {d['confidence']} | status {d['status']} | {d['path']}:{d['line']}",
        )
        _p(pdf, d["message"])
        if rep.options.include_code and d.get("code"):
            _p(pdf, f"Code: {d['code']}")
        for i, t in enumerate(d["trace"], start=1):
            _p(
                pdf,
                f"  {i}. [{t['kind']}] {t['path']}:{t['line']} - {t['description']}"
                + (f" | {t['code']}" if t["code"] else ""),
            )
        if d["impact"]:
            _p(pdf, f"Impact: {d['impact']}")
        if d["remediation"]:
            _p(pdf, f"Remediation: {d['remediation']}")
        pdf.ln(2)

    if rep.endpoints is not None:
        _h2(pdf, "API inventory")
        shown = rep.endpoints[:150]
        _table(
            pdf,
            ["Method", "Path", "Authn", "Authz"],
            [
                [
                    str(e.get("method", "")),
                    str(e.get("path", "")),
                    str(e.get("auth", "")),
                    str(e.get("authz", "")),
                ]
                for e in shown
            ],
            [20, 90, 35, 35],
        )
        if len(rep.endpoints) > len(shown):
            _p(
                pdf,
                f"{len(rep.endpoints) - len(shown)} more endpoint(s) are in the JSON and HTML reports.",
            )
    _h2(pdf, "Limitations and warnings")
    for x in [*s.get("limitations", []), *rep.scan["warnings"]]:
        _p(pdf, f"- {_r(x, 600)}")
    _h2(pdf, "Provenance")
    for k, v in rep.input_sha256.items():
        _p(pdf, f"{k}: {v}")
    return bytes(pdf.output())
