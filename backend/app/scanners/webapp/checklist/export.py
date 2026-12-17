# ruff: noqa: E501 - checklist wording and tables read better unwrapped
"""Checklist exports: a printable sign-off sheet (HTML) and a CSV.

Input is a stored `checklist.json`. Details contain text observed on the target, so HTML is
escaped and CSV cells are formula-neutralised.
"""

from __future__ import annotations

import csv
import io
from html import escape
from typing import Any

from app.reports.exports import _csv_safe

LABELS = {"pass": "Pass", "fail": "Fail", "na": "N/A", "pending": "Pending"}


def to_csv(data: dict[str, Any]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["No.", "Section", "Security Check", "Expected Result", "Status", "Details"])
    for section in data["sections"]:
        for row in section["rows"]:
            cells = (row["no"], section["title"], row["name"], row["expected"], LABELS[row["status"]], row["detail"])
            writer.writerow([_csv_safe(c) for c in cells])
    return buf.getvalue().encode("utf-8-sig")  # BOM: Excel reads it as UTF-8


_STYLE = """
body{font:13px/1.45 system-ui,Segoe UI,Arial,sans-serif;color:#1a1a1a;max-width:1100px;margin:24px auto;padding:0 16px}
h1{font-size:20px;margin:0 0 4px}h2{font-size:14px;margin:22px 0 6px}
table{border-collapse:collapse;width:100%}th,td{border:1px solid #c9c9c9;padding:5px 7px;text-align:left;vertical-align:top}
th{background:#f0f2f5}td.no{width:32px;text-align:center}td.status{width:172px;white-space:nowrap}
td.detail{font-size:11.5px;color:#444;overflow-wrap:anywhere}
.fail{background:#fdecea}.pass{background:#edf7ee}.meta{color:#555}.sign p{margin:14px 0}
@media print{body{margin:0;max-width:none}tr{break-inside:avoid}}
"""


def _boxes(status: str) -> str:
    cells = [f"{'☑' if status == s else '☐'} {LABELS[s]}" for s in ("pass", "fail", "na")]
    return " ".join(cells) + ("<br><b>☑ Pending</b>" if status == "pending" else "")


def to_html(data: dict[str, Any]) -> bytes:
    counts = {c["status"]: c["count"] for c in data["counts"]}
    out = [
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
        f"<title>Security inspection checklist</title><style>{_STYLE}</style></head><body>",
        "<h1>Security inspection checklist</h1>",
        f'<p class="meta">Target(s): {escape(", ".join(data["targets"]))}<br>Scanned: {escape(data["generated_at"][:19].replace("T", " "))} UTC</p>',
    ]
    if data.get("stopped_early"):
        out.append(f'<p class="fail"><b>The scan stopped early ({escape(str(data["stopped_early"]))}). Results are partial.</b></p>')
    failed: list[dict[str, Any]] = []
    for index, section in enumerate(data["sections"], 1):
        out.append(f"<h2>{index}. {escape(section['title'])}</h2><table><thead><tr><th>No.</th><th>Security Check</th><th>Expected Result</th><th>Status</th><th>Details</th></tr></thead><tbody>")
        for row in section["rows"]:
            status = row["status"]
            if status == "fail":
                failed.append(row)
            cls = f' class="{status}"' if status in ("pass", "fail") else ""
            out.append(
                f'<tr{cls}><td class="no">{row["no"]}</td><td>{escape(row["name"])}</td><td>{escape(row["expected"])}</td>'
                f'<td class="status">{_boxes(status)}</td><td class="detail">{escape(row["detail"])}</td></tr>'
            )
        out.append("</tbody></table>")
    out.append(f"<h2>{len(data['sections']) + 1}. Final Inspection Summary</h2><table><tbody>")
    for label, value in (
        ("Total Checks", data["total"]), ("Passed", counts.get("pass", 0)), ("Failed", counts.get("fail", 0)),
        ("Not Applicable", counts.get("na", 0)), ("Pending", counts.get("pending", 0)), ("Critical Issues", ""),
    ):
        out.append(f"<tr><th>{label}</th><td>{value}</td></tr>")
    out.append("</tbody></table><h2>Failed checks</h2><table><thead><tr><th>No.</th><th>Finding</th><th>Severity</th><th>Remediation</th><th>Owner</th></tr></thead><tbody>")
    for row in failed:
        out.append(f'<tr><td class="no">{row["no"]}</td><td>{escape(row["name"])}<br><span class="meta">{escape(row["detail"])}</span></td><td></td><td></td><td></td></tr>')
    if not failed:
        out.append('<tr><td colspan="5">No check failed. Pending checks have not been verified.</td></tr>')
    out.append('</tbody></table><h2>Final Approval</h2><div class="sign">')
    for line in (
        "Frontend security inspection completed.", "Backend API security inspection completed.",
        "Failed checks reviewed and remediated.", "Retesting completed.", "VAPT report reviewed.",
        "UAT security sign-off received.",
    ):
        out.append(f"<p>☐ {line}</p>")
    out.append(
        "<p>Inspected By: __________________</p><p>DevOps Reviewer: __________________</p>"
        "<p>Security Reviewer: __________________</p><p>Final Status: PASS / FAIL / CONDITIONAL PASS</p></div>"
        '<p class="meta">Automated results cover only the checks marked Pass or Fail. They do not by themselves certify VAPT compliance.</p>'
        "</body></html>"
    )
    return "".join(out).encode("utf-8")
