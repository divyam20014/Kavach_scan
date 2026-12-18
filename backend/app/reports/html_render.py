"""Semantic HTML report rendering (MASTER_SPEC §10.1/§10.2).

Every piece of operator/scanner-derived text is passed through `html.escape` before being
placed in the page — titles, notes, evidence excerpts and imported content are never trusted
as markup (Phase 08/09's "never render raw HTML" rule applies here too). The same `ReportData`
object also drives the PDF renderer and the JSON/CSV exporters, so a reader comparing the
HTML to a CSV export sees the identical finding set.
"""

from __future__ import annotations

from html import escape as _e

from app.models.common import Severity
from app.models.finding import Finding
from app.reports.builder import ReportData
from app.services.findings import module_for
from app.services.risk import score_finding

_SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFORMATIONAL,
]

_STYLE = """
:root { color-scheme: light; --ink:#0f172a; --muted:#64748b; --line:#e2e8f0; --bg:#f8fafc;
  --crit:#c92a2a; --high:#e8590c; --med:#f08c00; --low:#1c7ed6; --info:#868e96; --ok:#2f9e44;
  /* Text-safe severity inks (>= 4.5:1 on their soft tint and on white). */
  --crit-ink:#a61e1e; --high-ink:#b43c00; --med-ink:#7a4f00; --low-ink:#1864ab; --info-ink:#495057;
  --crit-soft:#fff5f5; --high-soft:#fff4e6; --med-soft:#fff9db; --low-soft:#e7f5ff;
  --info-soft:#f1f3f5; --ok-ink:#1b6b2f; }
* { box-sizing: border-box; }
body { font-family: -apple-system, 'Segoe UI', Roboto, Arial, sans-serif; color: var(--ink);
  margin: 0; line-height: 1.55; background: #fff; overflow-wrap: break-word; }
a { color: #1864ab; } a:focus-visible { outline: 3px solid #1d4ed8; outline-offset: 2px; }
header.cover { padding: 3.5rem 2rem 2.5rem; background: #0f172a; color: #fff; }
header.cover > * { max-width: 960px; margin-left: auto; margin-right: auto; }
header.cover h1 { font-size: 2.1rem; margin: 0.75rem auto 0.25rem; letter-spacing: -0.01em; }
header.cover p { margin: 0.2rem auto; color: #cbd5e1; }
header.cover .muted { color: #94a3b8; }
.classification { display: block; width: fit-content; padding: 0.2rem 0.7rem; background: #b91c1c;
  color: #fff !important; font-weight: 700; font-size: 0.75rem; letter-spacing: 0.08em;
  text-transform: uppercase; border-radius: 4px; }
main { max-width: 960px; margin: 0 auto; padding: 1rem 2rem 4rem; }
main p, main li { max-width: 75ch; }  /* readable line length */
.skip { position: absolute; left: -999px; } .skip:focus { left: 1rem; top: 1rem; background: #fff;
  padding: 0.4rem 0.8rem; z-index: 10; }
section { margin: 2.5rem 0; }
h2 { font-size: 1.35rem; border-bottom: 2px solid var(--ink); padding-bottom: 0.3rem; }
h3.sevgroup { display: flex; align-items: center; gap: 0.5rem; margin: 2rem 0 0.25rem;
  font-size: 1.05rem; border-bottom: 1px solid var(--line); padding-bottom: 0.25rem; }
h3.sevgroup .count { color: var(--muted); font-weight: 500; font-size: 0.9rem; }
h3 { font-size: 1.1rem; }
h4 { margin: 0 0 0.35rem; font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.08em; }
table { width: 100%; border-collapse: collapse; margin: 1rem 0; font-size: 0.92rem; }
th, td { border-bottom: 1px solid var(--line); padding: 0.5rem 0.6rem; text-align: left;
  vertical-align: top; }
thead th { background: var(--bg); border-bottom: 2px solid var(--line); font-size: 0.78rem;
  text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
tbody th { font-weight: 600; width: 11rem; color: var(--muted); }
thead { display: table-header-group; } /* repeats on each printed page */
tr { page-break-inside: avoid; }
.sev-critical { color: var(--crit-ink); font-weight: 700; }
.sev-high { color: var(--high-ink); font-weight: 700; }
.sev-medium { color: var(--med-ink); font-weight: 700; }
.sev-low { color: var(--low-ink); font-weight: 600; }
.sev-informational { color: var(--info-ink); }
/* Severity is a shape + a word, never colour alone. */
.sev-critical::before, .t-critical span::before { content: "\\25C6\\00a0"; }
.sev-high::before, .t-high span::before { content: "\\25B2\\00a0"; }
.sev-medium::before, .t-medium span::before { content: "\\25A0\\00a0"; }
.sev-low::before, .t-low span::before { content: "\\25CF\\00a0"; }
.sev-informational::before, .t-informational span::before { content: "\\25CB\\00a0"; }
.badge { display: inline-block; padding: 0.1rem 0.5rem; border-radius: 999px;
  font-size: 0.7rem; font-weight: 700; letter-spacing: 0.04em; vertical-align: middle; }
.badge { border: 1px solid currentColor; }
.badge.sev-critical { background: var(--crit-soft); color: var(--crit-ink); }
.badge.sev-high { background: var(--high-soft); color: var(--high-ink); }
.badge.sev-medium { background: var(--med-soft); color: var(--med-ink); }
.badge.sev-low { background: var(--low-soft); color: var(--low-ink); }
.badge.sev-informational { background: var(--info-soft); color: var(--info-ink); }
.sevbar { display: flex; height: 14px; border-radius: 7px; overflow: hidden;
  background: var(--line);
  margin: 0.75rem 0; }
.sevbar span { display: block; height: 100%; }
.sevbar .b-critical { background: var(--crit); } .sevbar .b-high { background: var(--high); }
.sevbar .b-medium { background: var(--med); } .sevbar .b-low { background: var(--low); }
.sevbar .b-informational { background: var(--info); }
.tiles { display: flex; gap: 0.6rem; flex-wrap: wrap; margin: 1rem 0; }
.tile { flex: 1 1 120px; border: 1px solid var(--line); border-radius: 8px; padding: 0.6rem 0.8rem;
  border-top: 4px solid var(--info); }
.tile b { display: block; font-size: 1.6rem; line-height: 1.1; }
.tile span { font-size: 0.75rem; color: var(--muted); text-transform: uppercase;
  letter-spacing: 0.05em; }
.tile.t-critical { border-top-color: var(--crit); } .tile.t-high { border-top-color: var(--high); }
.tile.t-medium { border-top-color: var(--med); } .tile.t-low { border-top-color: var(--low); }
.tile.t-critical b { color: var(--crit-ink); } .tile.t-high b { color: var(--high-ink); }
.tile.t-medium b { color: var(--med-ink); } .tile.t-low b { color: var(--low-ink); }
.summary-box { border: 1px solid var(--line); border-left: 5px solid var(--ink); border-radius: 8px;
  padding: 0.8rem 1.1rem; background: var(--bg); margin: 1rem 0; }
.summary-box p { margin: 0.25rem 0; } .summary-box ol { margin: 0.4rem 0 0; padding-left: 1.2rem; }
.tablewrap { overflow-x: auto; -webkit-overflow-scrolling: touch; }
.finding { border: 1px solid var(--line); border-left: 5px solid var(--info); border-radius: 8px;
  padding: 1rem 1.25rem; margin: 1.25rem 0; }
.finding.f-critical { border-left-color: var(--crit); }
.finding.f-high { border-left-color: var(--high); }
.finding.f-medium { border-left-color: var(--med); }
.finding.f-low { border-left-color: var(--low); }
.finding h3 { margin: 0 0 0.3rem; }
.meta { color: var(--muted); font-size: 0.82rem; margin: 0 0 0.75rem; }
.blk { margin: 0.8rem 0; padding: 0.6rem 0.9rem; border-radius: 6px; background: var(--bg);
  border-left: 4px solid var(--line); }
.blk p { margin: 0.3rem 0; } .blk ul, .blk ol { margin: 0.3rem 0; padding-left: 1.2rem; }
.blk-issue { border-left-color: var(--low); } .blk-issue h4 { color: var(--low); }
.blk-evidence { border-left-color: #475569; } .blk-evidence h4 { color: #475569; }
.blk-solution { border-left-color: var(--ok); background: #f0fdf4; }
.blk-solution h4 { color: var(--ok-ink); }
.blk-ref { background: transparent; border-left-color: var(--line); font-size: 0.85rem; }
.blk-ref h4 { color: var(--muted); }
.muted { color: var(--muted); font-size: 0.9em; }
.evidence, .code { background: #0f172a; color: #e2e8f0; border-radius: 6px; padding: 0.7rem 0.9rem;
  white-space: pre-wrap; overflow-wrap: anywhere; font-family: ui-monospace, Consolas, monospace;
  font-size: 0.82em; margin: 0.4rem 0; display: block; }
code { font-family: ui-monospace, Consolas, monospace; font-size: 0.88em; background: #eef2f6;
  padding: 0 0.25rem; border-radius: 3px; }
.toc ol { columns: 2; padding-left: 1.2rem; } .toc a { color: var(--ink); }
.idx td:first-child { white-space: nowrap; }
footer.page-footer { text-align: center; color: var(--muted); font-size: 0.8em; padding: 1.5rem;
  border-top: 1px solid var(--line); }
@media (max-width: 640px) {
  header.cover { padding: 2rem 1rem 1.5rem; } header.cover h1 { font-size: 1.6rem; }
  main { padding: 0.5rem 1rem 3rem; } .toc ol { columns: 1; }
  table { display: block; overflow-x: auto; }  /* wide tables scroll inside, not the page */
  tbody th { width: auto; }
}
@media print {
  @page { margin: 2cm; }
  .skip { display: none; }
  .evidence, .code { background: #f1f5f9; color: #0f172a; border: 1px solid var(--line); }
  h2 { break-after: avoid; } h3.sevgroup { break-after: avoid; }
  thead th, .blk-solution, .blk { background: #fff; }
  header.cover { background: #fff; color: #000; border-bottom: 4px solid #000; }
  header.cover p { color: #333; }
  a { color: inherit; text-decoration: none; }
  .finding { break-inside: avoid; }
  .toc { display: none; }
  * { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
}
"""


def _sev_class(sev: str) -> str:
    return f"sev-{sev}"


def _fmt(dt: object) -> str:
    return _e(str(dt)) if dt else "—"


def blk(kind: str, title: str, inner: str) -> str:
    """One labelled report block: kind is issue | evidence | solution | ref."""
    return f'<div class="blk blk-{kind}"><h4>{_e(title)}</h4>{inner}</div>'


def sev_bar(counts: dict[str, int], order: list[str]) -> str:
    total = sum(counts.get(k, 0) for k in order) or 1
    segs = "".join(
        f'<span class="b-{k}" style="width:{counts.get(k, 0) * 100 / total:.2f}%" '
        f'title="{k.title()}: {counts.get(k, 0)}"></span>'
        for k in order
        if counts.get(k, 0)
    )
    tiles = "".join(
        f'<div class="tile t-{k}"><b>{counts.get(k, 0)}</b><span>{k.title()}</span></div>'
        for k in order
    )
    return f'<div class="tiles">{tiles}</div><div class="sevbar" aria-hidden="true">{segs}</div>'


def _cover(data: ReportData) -> str:
    p = data.project
    window = ""
    if p.authorization:
        window = (
            f"Authorized window: {_fmt(p.authorization.window_start)} "
            f"to {_fmt(p.authorization.window_end)}"
        )
    return f"""
<header class="cover">
  <p class="classification">{_e(data.filters.classification_label)}</p>
  <h1>{_e(data.filters.title)}</h1>
  <p>{_e(p.client_name)} — {_e(p.name)}</p>
  <p class="muted">Generated {_fmt(data.generated_at.isoformat())}</p>
  <p class="muted">{_e(window)}</p>
</header>
"""


def _priority_box(data: ReportData) -> str:
    """Plain-language headline: how many critical/high, and the first few to read."""
    urgent = [f for f in data.findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
    if not urgent:
        return (
            '<div class="summary-box"><p><strong>No Critical or High findings</strong> were '
            "reported by the checks that ran. Review the Medium and lower findings below.</p></div>"
        )
    crit = sum(1 for f in urgent if f.severity == Severity.CRITICAL)
    items = "".join(
        f'<li><span class="badge sev-{f.severity.value}">{_e(f.severity.value.upper())}</span> '
        f'<a href="#finding-{_e(f.finding_id)}">{_e(f.title)}</a></li>'
        for f in urgent[:5]
    )
    more = (
        f'<p class="muted">…and {len(urgent) - 5} more in the sections below.</p>'
        if len(urgent) > 5
        else ""
    )
    return (
        f'<div class="summary-box"><p><strong>{len(urgent)} finding(s) need attention '
        "first</strong> "
        f"({crit} Critical, {len(urgent) - crit} High). Fix these before anything else:</p>"
        f"<ol>{items}</ol>{more}</div>"
    )


def _toc(data: ReportData) -> str:
    entries = [("exec-h", "Executive summary")]
    if data.findings:
        entries.append(("index-h", "Findings at a glance"))
    entries += [
        ("scope-h", "Scope and authorization"),
        ("method-h", "Methodology"),
        ("coverage-h", "Scan coverage"),
        ("findings-h", "Finding details"),
    ]
    if data.assets:
        entries.append(("assets-h", "Attack surface inventory"))
    entries += [("limits-h", "Scan health and limitations"), ("appendix-h", "Appendix")]
    items = "".join(f'<li><a href="#{i}">{_e(t)}</a></li>' for i, t in entries)
    return f'<nav class="toc" aria-label="Contents"><ol>{items}</ol></nav>'


def _executive_summary(data: ReportData) -> str:
    total = len(data.findings)
    confirmed = data.status_counts.get("confirmed", 0)
    rows = "".join(
        f'<tr><td class="{_sev_class(s.value)}">{_e(s.value.title())}</td>'
        f"<td>{data.severity_counts.get(s.value, 0)}</td></tr>"
        for s in _SEVERITY_ORDER
    )
    return f"""
<section aria-labelledby="exec-h">
  <h2 id="exec-h">Executive summary</h2>
  <p>This assessment identified <strong>{total}</strong> finding(s) meeting the selected
  criteria, of which <strong>{confirmed}</strong> are analyst-confirmed. The table below shows
  the distribution by severity, as reported by the checks that were actually executed.</p>
  {_priority_box(data)}
  {sev_bar(data.severity_counts, [x.value for x in _SEVERITY_ORDER])}
  <table aria-label="Findings by severity">
    <thead><tr><th scope="col">Severity</th><th scope="col">Count</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
  <p><strong>This report does not claim the assessed system is secure.</strong> It reflects
  only the checks executed within the configured scope and limits — see "Limitations" below.</p>
</section>
"""


def _scope_section(data: ReportData) -> str:
    p = data.project
    auth = p.authorization
    auth_html = "<p>No authorization record is present for this project.</p>"
    if auth:
        auth_html = f"""
    <table aria-label="Authorization">
      <tbody>
        <tr><th scope="row">Organization</th><td>{_e(auth.organization)}</td></tr>
        <tr><th scope="row">Target owner</th><td>{_e(auth.target_owner)}</td></tr>
        <tr><th scope="row">Authorized by</th><td>{_e(auth.authorized_by)}</td></tr>
        <tr><th scope="row">Reference</th><td>{_e(auth.reference or "—")}</td></tr>
        <tr><th scope="row">Window</th>
          <td>{_fmt(auth.window_start)} – {_fmt(auth.window_end)}</td></tr>
      </tbody>
    </table>
"""
    scope = p.scope
    hosts = ", ".join(_e(h) for h in scope.hosts) or "—"
    ports = ", ".join(str(x) for x in scope.ports) or "—"
    return f"""
<section aria-labelledby="scope-h">
  <h2 id="scope-h">Scope and authorization</h2>
  {auth_html}
  <table aria-label="Scope definition">
    <tbody>
      <tr><th scope="row">Hosts</th><td>{hosts}</td></tr>
      <tr><th scope="row">Ports</th><td>{ports}</td></tr>
      <tr><th scope="row">Schemes</th><td>{", ".join(_e(s) for s in scope.schemes)}</td></tr>
    </tbody>
  </table>
</section>
"""


def _methodology_section(data: ReportData) -> str:
    modules = sorted({s.scan.module.value for s in data.scans}) or ["none executed"]
    tool_rows = (
        "".join(
            f"<tr><td>{_e(k)}</td><td>{_e(v)}</td></tr>"
            for k, v in sorted(data.tool_versions.items())
        )
        or '<tr><td colspan="2">No external tool versions were recorded.</td></tr>'
    )
    return f"""
<section aria-labelledby="method-h">
  <h2 id="method-h">Methodology</h2>
  <p>Modules exercised: {", ".join(_e(m) for m in modules)}.</p>
  <table aria-label="Tool versions">
    <thead><tr><th scope="col">Tool</th><th scope="col">Version</th></tr></thead>
    <tbody>{tool_rows}</tbody>
  </table>
</section>
"""


def _coverage_section(data: ReportData) -> str:
    rows = (
        "".join(
            f"<tr><td>{_e(s.scan.scan_id[:12])}…</td><td>{_e(s.scan.module.value)}</td>"
            f"<td>{_e(s.scan.state.value)}</td><td>{s.coverage_total}</td>"
            f"<td>{s.coverage_skipped}</td><td>{s.coverage_errors}</td></tr>"
            for s in data.scans
        )
        or '<tr><td colspan="6">No scans matched the selected filters.</td></tr>'
    )
    return f"""
<section aria-labelledby="coverage-h">
  <h2 id="coverage-h">Scan coverage</h2>
  <table aria-label="Scan coverage">
    <thead><tr><th scope="col">Scan</th><th scope="col">Module</th><th scope="col">State</th>
    <th scope="col">Checks</th><th scope="col">Skipped</th><th scope="col">Errors</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</section>
"""


def _finding_html(data: ReportData, f: Finding) -> str:
    assets_by_id = {a.asset_id: a for a in data.assets}
    linked_assets = [assets_by_id[aid] for aid in f.affected_asset_ids if aid in assets_by_id]
    breakdown = score_finding(f, linked_assets)
    mappings = (
        "".join(
            f"<li>{_e(m.catalog)} {_e(m.catalog_version)} — {_e(m.entry_id)}"
            f"{f': {_e(m.title)}' if m.title else ''}"
            f' <span class="muted">({_e(m.rationale)})</span></li>'
            for m in f.mappings
        )
        or "<li>No standards mapping assigned.</li>"
    )
    cvss_html = ""
    if f.cvss:
        cvss_html = (
            f"<p><strong>CVSS {_e(f.cvss.version)}:</strong> "
            f"<code>{_e(f.cvss.vector)}</code> — base score {f.cvss.base_score} "
            f"(verified by {_e(f.cvss.calculator or 'cvss')})</p>"
        )
    refs = "".join(f'<li><a href="{_e(r)}">{_e(r)}</a></li>' for r in f.references)
    evidence = data.evidence_by_finding.get(f.finding_id, [])
    evidence_html = "".join(
        f'<div class="evidence">{_e(ev.request_excerpt)}\n\n{_e(ev.response_excerpt)}</div>'
        for ev in evidence
    )
    sources = "".join(
        f"<li>{_e(s.tool)} {_e(s.tool_version)} — rule {_e(s.rule_id or '—')}"
        f"{f', original rating: {_e(s.original_severity)}' if s.original_severity else ''}</li>"
        for s in f.sources
    )
    url_line = f"<p><strong>Affected:</strong> <code>{_e(f.url)}</code></p>" if f.url else ""
    impact_line = (
        f"<p><strong>Business impact:</strong> {_e(f.business_impact)}</p>"
        if f.business_impact
        else ""
    )
    issue = blk(
        "issue",
        "Issue",
        f"<p>{_e(f.summary) or '<em>No summary provided.</em>'}</p>{url_line}{impact_line}",
    )
    ev_parts = evidence_html
    if f.technical_detail:
        ev_parts += f'<div class="evidence">{_e(f.technical_detail)}</div>'
    if not ev_parts:
        ev_parts = '<p class="muted">No captured evidence is attached to this finding.</p>'
    evidence_block = blk("evidence", "Evidence", ev_parts)
    solution = blk(
        "solution",
        "Solution",
        f"<p>{_e(f.remediation) or '<em>Not yet documented.</em>'}</p>",
    )
    ref_inner = cvss_html + f"<p>Standards mapping:</p><ul>{mappings}</ul>"
    if refs:
        ref_inner += f"<p>References:</p><ul>{refs}</ul>"
    if sources:
        ref_inner += f"<p>Source provenance:</p><ul>{sources}</ul>"
    status_line = (
        f"Confidence: {_e(f.confidence.value)} · "
        f"Analyst status: {_e(f.analyst_status.value)} · "
        f"Module: {_e(module_for(f))} · "
        f"Internal risk score: {breakdown.score}/100 ({_e(breakdown.tier)}) — not CVSS"
    )
    sev = f.severity.value
    return f"""
<article class="finding f-{sev}" id="finding-{_e(f.finding_id)}">
  <h3><span class="badge sev-{sev}">{_e(sev.upper())}</span> {_e(f.title)}</h3>
  <p class="meta">{status_line}</p>
  {issue}
  {evidence_block}
  {solution}
  {blk("ref", "Classification and references", ref_inner)}
</article>
"""


def _findings_index(data: ReportData) -> str:
    if not data.findings:
        return ""
    rows = "".join(
        f'<tr><td><span class="badge sev-{f.severity.value}">{_e(f.severity.value.upper())}'
        f'</span></td><td><a href="#finding-{_e(f.finding_id)}">{_e(f.title)}</a></td>'
        f"<td>{_e(f.url or '—')}</td></tr>"
        for f in data.findings
    )
    return f"""
<section aria-labelledby="index-h">
  <h2 id="index-h">Findings at a glance</h2>
  <table class="idx" aria-label="Findings index">
    <thead><tr><th scope="col">Severity</th><th scope="col">Issue</th>
    <th scope="col">Affected</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</section>
"""


def _findings_section(data: ReportData) -> str:
    if not data.findings:
        body = (
            "<p>No findings were detected by the checks executed, within the selected "
            "criteria and the scan limits described below. This report does not claim the "
            "assessed system is secure — see Scan health and limitations.</p>"
        )
    else:
        parts: list[str] = []
        for sev in _SEVERITY_ORDER:
            group = [f for f in data.findings if f.severity == sev]
            if not group:
                continue
            parts.append(
                f'<h3 class="sevgroup sev-{sev.value}">{_e(sev.value.title())} '
                f'<span class="count">({len(group)})</span></h3>'
            )
            parts.extend(_finding_html(data, f) for f in group)
        body = "".join(parts)
    return f"""
<section aria-labelledby="findings-h">
  <h2 id="findings-h">Finding details ({len(data.findings)})</h2>
  {body}
</section>
"""


def _assets_section(data: ReportData) -> str:
    if not data.assets:
        return ""
    rows = "".join(
        f"<tr><td>{_e(a.locator)}</td><td>{_e(a.asset_type.value)}</td>"
        f"<td>{_e(a.scope_status.value)}</td><td>{_e(a.criticality or '—')}</td></tr>"
        for a in data.assets
    )
    return f"""
<section aria-labelledby="assets-h">
  <h2 id="assets-h">Attack surface inventory ({len(data.assets)})</h2>
  <table aria-label="Asset inventory">
    <thead><tr><th scope="col">Locator</th><th scope="col">Type</th><th scope="col">Scope</th>
    <th scope="col">Criticality</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</section>
"""


def _limitations_section(data: ReportData) -> str:
    items = "".join(f"<li>{_e(x)}</li>" for x in data.limitations)
    return f"""
<section aria-labelledby="limits-h">
  <h2 id="limits-h">Scan health and limitations</h2>
  <ul>{items}</ul>
</section>
"""


def _appendix_section(data: ReportData) -> str:
    from app.standards import CATALOGS

    catalog_rows = "".join(
        f"<tr><td>{_e(c.label)}</td><td>{_e(c.version)}</td><td>{_e(c.source)}</td></tr>"
        for c in CATALOGS.values()
    )
    return f"""
<section aria-labelledby="appendix-h">
  <h2 id="appendix-h">Appendix</h2>
  <h3>Standards catalogs referenced</h3>
  <table aria-label="Standards catalogs">
    <thead><tr><th scope="col">Catalog</th><th scope="col">Version</th>
    <th scope="col">Source</th></tr></thead>
    <tbody>{catalog_rows}</tbody>
  </table>
  <h3>Severity and confidence definitions</h3>
  <p>Severity reflects the technical impact a scanner or imported report assigned, never
  recalculated by this application. Confidence reflects how certain the detection mechanism
  was (Confirmed, Probable, Potential, Needs review). An internal risk score, shown separately
  and never labelled CVSS, additionally weighs asset criticality, exposure, and verification
  evidence for triage — see the in-app Risk Scoring documentation.</p>
  <p class="muted">Report generated by VAPT Workbench {_e(data.filters.classification_label)}
  at {_fmt(data.generated_at.isoformat())}.</p>
</section>
"""


def render_html(data: ReportData) -> str:
    sections = "".join(
        [
            _executive_summary(data),
            _findings_index(data),
            _scope_section(data),
            _methodology_section(data),
            _coverage_section(data),
            _findings_section(data),
            _assets_section(data),
            _limitations_section(data),
            _appendix_section(data),
        ]
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_e(data.filters.title)} — {_e(data.project.name)}</title>
<style>{_STYLE}</style>
</head>
<body>
<a class="skip" href="#exec-h">Skip to the executive summary</a>
{_cover(data)}
<main>
{_toc(data)}
{sections}
</main>
<footer class="page-footer">{_e(data.filters.classification_label)} —
do not distribute outside the authorized recipients.</footer>
</body>
</html>
"""
