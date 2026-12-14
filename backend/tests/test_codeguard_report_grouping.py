"""Repeated findings of one rule are folded in the HTML/PDF report; the data exports stay complete."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app.reports import codeguard_report as cgr


def _rf(i: int, rule: str = "CG-AUTHZ-002", trace: int = 2, sev: str = "high") -> cgr.ReportFinding:
    ev: dict[str, Any] = {"rule_id": rule, "engine": "authorization", "title": "IDOR", "severity": sev, "path": f"api/f{i}.py",
                          "line": i, "message": f"DELETE /x{i}/{{id}}", "trace": [{"kind": "k", "path": "p", "line": 1}] * trace,
                          "fingerprint": f"fp{i}", "confidence": "potential", "cwe": [639], "owasp": []}
    return cgr.ReportFinding(ev, "new", f"id{i}")


def _report(findings: list[cgr.ReportFinding], **opts: Any) -> cgr.CodeGuardReport:
    return cgr.CodeGuardReport(
        options=cgr.ReportOptions(**opts), generated_at=datetime.now(UTC), project={"client": "c", "name": "n", "repository": "r"},
        scan={"scan_id": "s", "state": "completed", "finished_at": None, "warnings": []},
        summary={"completeness": "complete", "findings_total": len(findings), "engines": []}, findings=findings, endpoints=None,
        coverage=None, excluded={"false_positive_or_status": 0, "below_severity": 0},
        counts={"severity": {"high": len(findings)}, "status": {}, "engine": {}, "cwe": {}}, input_sha256={})


def test_repeats_fold_into_one_group_and_small_sets_and_flows_do_not() -> None:
    many = [_rf(i) for i in range(6)]
    out = cgr.group_findings(many)
    assert len(out) == 1 and isinstance(out[0], cgr.FindingGroup) and len(out[0].members) == 6
    assert all(isinstance(x, cgr.ReportFinding) for x in cgr.group_findings(many[:3]))
    flows = [_rf(i, rule="CG-PY-SQLI", trace=5) for i in range(6)]
    assert len(cgr.group_findings(flows)) == 6  # a data-flow trace is the evidence; never folded


def test_html_lists_every_location_once_and_can_be_switched_off() -> None:
    fs = [_rf(i) for i in range(6)]
    html = cgr.render_html(_report(fs))
    assert html.count("class='finding f-high'") == 1 and "&times;6" in html
    assert all(f"api/f{i}.py:{i}" in html for i in range(6))
    assert "6 findings are shown as 1 entries" in html
    assert _report(fs, group_repeated=False) and cgr.render_html(_report(fs, group_repeated=False)).count("class='finding f-high'") == 6


def test_json_export_is_never_grouped() -> None:
    import json

    data = json.loads(cgr.to_json(_report([_rf(i) for i in range(6)])))
    assert len(data["findings"]) == 6


def test_pdf_renders_a_group() -> None:
    import io

    from pypdf import PdfReader

    text = "".join(p.extract_text() for p in PdfReader(io.BytesIO(cgr.render_pdf(_report([_rf(i) for i in range(6)])))).pages)
    assert "x6" in text and "api/f5.py:5" in text
