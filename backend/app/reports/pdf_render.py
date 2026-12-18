"""Searchable/text PDF rendering via the maintained `fpdf2` library (MASTER_SPEC §10.1/§10.2,
TBD-065). Content mirrors `html_render.py` section-for-section so the HTML and PDF never
diverge on what they include — both are driven by the same `ReportData` snapshot.

Text is written with `multi_cell`/`cell`, never an image of a page, so the resulting PDF
keeps selectable/searchable text (no screenshots).
"""

from __future__ import annotations

from fpdf import FPDF, XPos, YPos
from fpdf.fonts import FontFace

from app.models.finding import Finding
from app.reports.builder import ReportData
from app.services.findings import module_for
from app.services.risk import score_finding

_MARGIN = 15
_W = 210 - 2 * _MARGIN

_INK = (15, 23, 42)
_MUTED = (71, 85, 105)
_LINE = (226, 232, 240)
_SOFT = (248, 250, 252)
_SEV_COLOR = {
    "critical": (201, 42, 42),
    "high": (232, 89, 12),
    "medium": (240, 140, 0),
    "low": (28, 126, 214),
    "informational": (134, 142, 150),
}
_SEV_LABEL = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "informational": "INFO",
}
_SEV_ORDER = ("critical", "high", "medium", "low", "informational")


class ReportPDF(FPDF):
    def __init__(self, title: str, classification: str) -> None:
        super().__init__(format="A4", unit="mm")
        self._title = title
        self._classification = classification
        self.set_margins(_MARGIN, _MARGIN, _MARGIN)
        self.set_auto_page_break(auto=True, margin=18)
        self.alias_nb_pages()
        self.set_title(title)
        self.set_creator("Kavach")

    def header(self) -> None:
        if self.page_no() == 1:
            return  # the cover page draws its own heading
        self.set_font("Helvetica", "B", 8)
        self.set_text_color(*_MUTED)
        self.cell(_W - 60, 6, _ascii_safe(self._title)[:80], new_x=XPos.RIGHT, new_y=YPos.TOP)
        self.set_text_color(185, 28, 28)
        self.cell(
            60,
            6,
            _ascii_safe(self._classification).upper(),
            align="R",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        self.set_draw_color(*_LINE)
        self.line(_MARGIN, self.get_y(), 210 - _MARGIN, self.get_y())
        self.ln(4)
        self.set_text_color(*_INK)

    def footer(self) -> None:
        if self.page_no() == 1:
            return
        self.set_y(-12)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(*_MUTED)
        self.cell(
            0,
            8,
            _ascii_safe(f"{self._classification} - Page {self.page_no()} of {{nb}}"),
            align="C",
        )
        self.set_text_color(*_INK)


def _ascii_safe(text: str) -> str:
    """fpdf2's built-in Helvetica font is latin-1 only; non-latin-1 characters (smart
    quotes, the bullet middot, emoji…) are replaced rather than raising, since a report must
    still generate even when source text contains characters outside that range."""
    return text.encode("latin-1", "replace").decode("latin-1")


def _h2(pdf: ReportPDF, text: str) -> None:
    if pdf.get_y() > 297 - 55:
        pdf.add_page()
    pdf.ln(4)
    pdf.start_section(_ascii_safe(text))
    pdf.set_font("Helvetica", "B", 14)
    pdf.set_text_color(*_INK)
    pdf.cell(0, 8, _ascii_safe(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_draw_color(*_INK)
    pdf.set_line_width(0.5)
    pdf.line(_MARGIN, pdf.get_y(), 210 - _MARGIN, pdf.get_y())
    pdf.set_line_width(0.2)
    pdf.ln(3)
    pdf.set_font("Helvetica", size=10)


def _p(pdf: ReportPDF, text: str, size: int = 10, muted: bool = False) -> None:
    pdf.set_font("Helvetica", "", size)
    pdf.set_text_color(*(_MUTED if muted else _INK))
    pdf.multi_cell(0, 5.2, _ascii_safe(text), align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_text_color(*_INK)
    pdf.ln(1)


def _label(pdf: ReportPDF, text: str, color: tuple[int, int, int] = _MUTED) -> None:
    if pdf.get_y() > 297 - 40:
        pdf.add_page()
    pdf.set_font("Helvetica", "B", 8)
    pdf.set_text_color(*color)
    pdf.cell(0, 5, _ascii_safe(text.upper()), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_text_color(*_INK)


def _code(pdf: ReportPDF, text: str) -> None:
    """Monospace block on a light panel; long unbroken tokens wrap instead of overflowing."""
    pdf.set_font("Courier", "", 8)
    pdf.set_fill_color(241, 245, 249)
    pdf.set_draw_color(*_LINE)
    safe = _ascii_safe(text)
    safe = " ".join(
        w if len(w) <= 90 else " ".join(w[i : i + 90] for i in range(0, len(w), 90))
        for w in safe.split(" ")
    )
    pdf.multi_cell(0, 4.2, safe, border=1, fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 10)
    pdf.ln(1.5)


def _badge(pdf: ReportPDF, severity: str) -> None:
    sev = severity.lower()
    label = _SEV_LABEL.get(sev, sev.upper())
    pdf.set_fill_color(*_SEV_COLOR.get(sev, _SEV_COLOR["informational"]))
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 8)
    pdf.cell(22, 6, label, align="C", fill=True)
    pdf.set_text_color(*_INK)


def _table(pdf: ReportPDF, headers: list[str], rows: list[list[str]], widths: list[int]) -> None:
    total = sum(widths)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_draw_color(*_LINE)
    with pdf.table(
        col_widths=tuple(widths),
        width=total,
        line_height=5.5,
        text_align="LEFT",
        align="L",
        borders_layout="HORIZONTAL_LINES",
        padding=1.5,
        headings_style=FontFace(emphasis="BOLD", color=(255, 255, 255), fill_color=_INK),
    ) as table:
        head = table.row()
        for h in headers:
            head.cell(_ascii_safe(h))
        for i, r in enumerate(rows):
            row = table.row()
            style = FontFace(fill_color=_SOFT if i % 2 else (255, 255, 255))
            for c in r:
                row.cell(_ascii_safe(c), style=style)
        if not rows:
            table.row().cell(
                "None.", colspan=len(headers), style=FontFace(fill_color=(255, 255, 255))
            )
    pdf.ln(3)


def _tiles(pdf: ReportPDF, counts: dict[str, int]) -> None:
    gap = 2.5
    w = (_W - gap * 4) / 5
    y = pdf.get_y()
    for i, sev in enumerate(_SEV_ORDER):
        x = _MARGIN + i * (w + gap)
        color = _SEV_COLOR[sev]
        pdf.set_fill_color(*color)
        pdf.rect(x, y, w, 1.6, style="F")
        pdf.set_draw_color(*_LINE)
        pdf.rect(x, y, w, 20)
        pdf.set_xy(x, y + 4)
        pdf.set_font("Helvetica", "B", 18)
        pdf.set_text_color(*color)
        pdf.cell(w, 8, str(counts.get(sev, 0)), align="C")
        pdf.set_xy(x, y + 13)
        pdf.set_font("Helvetica", "B", 7)
        pdf.set_text_color(*_MUTED)
        pdf.cell(w, 4, _SEV_LABEL[sev], align="C")
    pdf.set_text_color(*_INK)
    pdf.set_y(y + 24)
    total = sum(counts.get(s, 0) for s in _SEV_ORDER)
    if total:
        x = _MARGIN
        for sev in _SEV_ORDER:
            n = counts.get(sev, 0)
            if not n:
                continue
            seg = _W * n / total
            pdf.set_fill_color(*_SEV_COLOR[sev])
            pdf.rect(x, pdf.get_y(), seg, 3, style="F")
            x += seg
        pdf.ln(7)


def _finding_block(pdf: ReportPDF, data: ReportData, f: Finding) -> None:
    assets_by_id = {a.asset_id: a for a in data.assets}
    linked = [assets_by_id[aid] for aid in f.affected_asset_ids if aid in assets_by_id]
    breakdown = score_finding(f, linked)
    sev = f.severity.value
    if pdf.get_y() > 297 - 60:
        pdf.add_page()
    pdf.ln(2)
    top = pdf.get_y()
    pdf.set_x(_MARGIN + 3)
    _badge(pdf, sev)
    pdf.set_x(_MARGIN + 27)
    pdf.set_font("Helvetica", "B", 11)
    pdf.multi_cell(_W - 27, 6, _ascii_safe(f.title), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_x(_MARGIN + 3)
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*_MUTED)
    pdf.multi_cell(
        _W - 3,
        4.6,
        _ascii_safe(
            f"Confidence: {f.confidence.value}  |  Analyst status: {f.analyst_status.value}  |  "
            f"Module: {module_for(f)}  |  Internal risk: {breakdown.score}/100 "
            f"({breakdown.tier}) - not CVSS"
        ),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_text_color(*_INK)
    pdf.ln(1.5)

    def heading(label: str, color: tuple[int, int, int] = _MUTED) -> None:
        _label(pdf, label, color)

    heading("Issue", (24, 100, 171))
    if f.url:
        _p(pdf, f"Affected: {f.url}", 9.5)
    _p(pdf, f.summary or "No summary provided.", 9.5)
    if f.business_impact:
        _p(pdf, f"Business impact: {f.business_impact}", 9.5)
    heading("Evidence", (71, 85, 105))
    evidence = data.evidence_by_finding.get(f.finding_id, [])
    for ev in evidence:
        _code(pdf, f"Request: {ev.request_excerpt}")
        _code(pdf, f"Response: {ev.response_excerpt}")
    if f.technical_detail:
        _p(pdf, f.technical_detail, 9.5)
    if not evidence and not f.technical_detail:
        _p(pdf, "No captured evidence is attached to this finding.", 9.5, muted=True)
    heading("Solution", (27, 107, 47))
    _p(pdf, f.remediation or "Not yet documented.", 9.5)
    refs: list[str] = []
    if f.cvss:
        refs.append(
            f"CVSS {f.cvss.version}: {f.cvss.vector} (base score {f.cvss.base_score}, "
            f"verified by {f.cvss.calculator or 'cvss'})"
        )
    for m in f.mappings:
        refs.append(
            f"Mapping: {m.catalog} {m.catalog_version} {m.entry_id}"
            f"{' - ' + m.title if m.title else ''}"
        )
    for s in f.sources:
        refs.append(
            f"Source: {s.tool} {s.tool_version} rule={s.rule_id or '-'}"
            f"{' original=' + s.original_severity if s.original_severity else ''}"
        )
    if refs:
        heading("References")
        for r in refs:
            _p(pdf, r, 8.5, muted=True)
    # Severity-coloured rule down the left of the card (spans pages cleanly: drawn on last page).
    if pdf.get_y() > top:  # False when the card broke onto a new page; skip the rule then
        pdf.set_fill_color(*_SEV_COLOR.get(sev, _SEV_COLOR["informational"]))
        pdf.rect(_MARGIN, top, 1.2, pdf.get_y() - top, style="F")
    pdf.set_draw_color(*_LINE)
    pdf.line(_MARGIN, pdf.get_y() + 1, 210 - _MARGIN, pdf.get_y() + 1)
    pdf.ln(4)


def _render_toc(pdf: FPDF, outline: list) -> None:
    pdf.set_xy(_MARGIN, pdf.get_y())
    pdf.set_font("Helvetica", "B", 14)
    pdf.set_text_color(*_INK)
    pdf.cell(0, 8, "Contents", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(2)
    pdf.set_font("Helvetica", "", 11)
    for sec in outline:
        link = pdf.add_link(page=sec.page_number)
        pdf.set_text_color(*_INK)
        pdf.cell(_W - 12, 8, _ascii_safe(sec.name), link=link)
        pdf.cell(
            12, 8, str(sec.page_number), align="R", link=link, new_x=XPos.LMARGIN, new_y=YPos.NEXT
        )
        pdf.set_draw_color(*_LINE)
        pdf.line(_MARGIN, pdf.get_y(), 210 - _MARGIN, pdf.get_y())


def render_pdf(data: ReportData) -> bytes:
    pdf = ReportPDF(data.filters.title, data.filters.classification_label)

    pdf.add_page()
    pdf.set_fill_color(*_INK)
    pdf.rect(0, 0, 210, 297, style="F")
    pdf.set_fill_color(185, 28, 28)
    pdf.rect(_MARGIN, 60, 70, 8, style="F")
    pdf.set_xy(_MARGIN, 60)
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(70, 8, _ascii_safe(data.filters.classification_label).upper(), align="C")
    pdf.set_xy(_MARGIN, 80)
    pdf.set_font("Helvetica", "B", 26)
    pdf.multi_cell(_W, 12, _ascii_safe(data.filters.title), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(4)
    pdf.set_font("Helvetica", "", 13)
    pdf.set_text_color(203, 213, 225)
    pdf.multi_cell(
        _W,
        8,
        _ascii_safe(f"{data.project.client_name} - {data.project.name}"),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(148, 163, 184)
    pdf.cell(
        0,
        7,
        _ascii_safe(f"Generated {data.generated_at.strftime('%Y-%m-%d %H:%M UTC')}"),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_y(250)
    pdf.set_font("Helvetica", "", 8)
    pdf.multi_cell(
        _W,
        4.5,
        "Confidential. Prepared for the authorized recipient only. Findings reflect the checks "
        "executed within the configured scope and limits.",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_text_color(*_INK)

    pdf.add_page()
    pdf.insert_toc_placeholder(_render_toc, pages=1)
    _h2(pdf, "Executive summary")
    total = len(data.findings)
    confirmed = data.status_counts.get("confirmed", 0)
    _p(
        pdf,
        f"This assessment identified {total} finding(s) meeting the selected criteria, "
        f"of which {confirmed} are analyst-confirmed.",
    )
    _tiles(pdf, data.severity_counts)
    _p(
        pdf,
        "This report does not claim the assessed system is secure. It reflects only the "
        "checks executed within the configured scope and limits.",
        muted=True,
    )

    _h2(pdf, "Scope and authorization")
    auth = data.project.authorization
    if auth:
        _p(
            pdf,
            f"Organization: {auth.organization} | Target owner: {auth.target_owner} | "
            f"Authorized by: {auth.authorized_by}",
        )
        _p(pdf, f"Window: {auth.window_start.isoformat()} to {auth.window_end.isoformat()}")
    else:
        _p(pdf, "No authorization record is present for this project.")
    scope = data.project.scope
    _p(
        pdf,
        f"Hosts: {', '.join(scope.hosts) or '-'} | Ports: "
        f"{', '.join(str(p) for p in scope.ports) or '-'}",
    )

    _h2(pdf, "Methodology")
    modules = sorted({s.scan.module.value for s in data.scans}) or ["none executed"]
    _p(pdf, f"Modules exercised: {', '.join(modules)}.")
    _table(
        pdf,
        ["Tool", "Version"],
        [[k, v] for k, v in sorted(data.tool_versions.items())],
        [90, 90],
    )

    _h2(pdf, "Scan coverage")
    _table(
        pdf,
        ["Scan", "Module", "State", "Checks", "Skipped", "Errors"],
        [
            [
                s.scan.scan_id[:12],
                s.scan.module.value,
                s.scan.state.value,
                str(s.coverage_total),
                str(s.coverage_skipped),
                str(s.coverage_errors),
            ]
            for s in data.scans
        ],
        [35, 30, 25, 20, 20, 20],
    )

    _h2(pdf, f"Finding details ({len(data.findings)})")
    if not data.findings:
        _p(
            pdf,
            "No findings were detected by the checks executed, within the selected "
            "criteria and the scan limits described below. This is not a claim that the "
            "assessed system is secure.",
        )
    for f in data.findings:
        _finding_block(pdf, data, f)

    if data.assets:
        _h2(pdf, f"Attack surface inventory ({len(data.assets)})")
        _table(
            pdf,
            ["Locator", "Type", "Scope", "Criticality"],
            [
                [a.locator, a.asset_type.value, a.scope_status.value, a.criticality or "-"]
                for a in data.assets
            ],
            [70, 30, 30, 30],
        )

    _h2(pdf, "Scan health and limitations")
    for item in data.limitations:
        _p(pdf, f"- {item}")

    out = pdf.output()
    return bytes(out)
