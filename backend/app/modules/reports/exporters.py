from __future__ import annotations

import html
import io
import re

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Mm, Pt, RGBColor
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import (
    Image as RLImage,
)
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.modules.reports.visuals import (
    build_visuals_data,
    render_bar_chart_png,
    render_process_flow_png,
    render_process_flow_svg,
)

_URL_OR_DOMAIN_RE = re.compile(r"(https?://[^\s<>\"')]+)", re.IGNORECASE)
_BARE_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

_TLP_BANNER_COLORS: dict[str, tuple[str, RGBColor]] = {
    "TLP:RED": ("B91C1C", RGBColor(255, 255, 255)),
    "TLP:AMBER:STRICT": ("D97706", RGBColor(255, 255, 255)),
    "TLP:AMBER+STRICT": ("D97706", RGBColor(255, 255, 255)),
    "TLP:AMBER": ("F59E0B", RGBColor(15, 23, 42)),
    "TLP:GREEN": ("15803D", RGBColor(255, 255, 255)),
    "TLP:CLEAR": ("E2E8F0", RGBColor(15, 23, 42)),
    "UNCLASSIFIED": ("CBD5E1", RGBColor(15, 23, 42)),
}


def _format_tlp_label(raw: object) -> str:
    val = str(raw or "tlp_amber").strip().lower()
    if val == "tlp_amber_strict":
        return "TLP:AMBER+STRICT"
    if val == "unclassified":
        return "UNCLASSIFIED"
    return val.replace("_", ":").upper()


def _defang_indicator(raw: str) -> str:
    """Deterministically defang URLs and IPv4 literals so exports never carry clickable links."""
    if not raw:
        return ""
    out = re.sub(r"https://", "hxxps://", raw, flags=re.IGNORECASE)
    out = re.sub(r"http://", "hxxp://", out, flags=re.IGNORECASE)
    if "://" in out or _BARE_IP_RE.fullmatch(out.strip()):
        out = out.replace(".", "[.]")
    else:
        out = out.replace(".", "[.]")
    return out


def _defang_prose_urls(text: str) -> str:
    """Defang inline http(s) URLs inside report prose/snapshots without altering ordinary dots."""
    if not text:
        return ""

    def _repl(match: re.Match[str]) -> str:
        token = match.group(0)
        token = re.sub(r"^https://", "hxxps://", token, flags=re.IGNORECASE)
        token = re.sub(r"^http://", "hxxp://", token, flags=re.IGNORECASE)
        return token.replace(".", "[.]")

    return _URL_OR_DOMAIN_RE.sub(_repl, text)


def _set_cell_shading(cell: object, hex_color: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()  # type: ignore[attr-defined]
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_color)
    tc_pr.append(shd)


def _mark_header_row(row: object) -> None:
    tr_pr = row._tr.get_or_add_trPr()  # type: ignore[attr-defined]
    tr_pr.append(OxmlElement("w:tblHeader"))


def _prevent_row_split(row: object) -> None:
    tr_pr = row._tr.get_or_add_trPr()  # type: ignore[attr-defined]
    tr_pr.append(OxmlElement("w:cantSplit"))


def _append_field(run: object, field_name: str) -> None:
    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = f" {field_name} "
    fld_sep = OxmlElement("w:fldChar")
    fld_sep.set(qn("w:fldCharType"), "separate")
    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")
    run._r.append(fld_begin)  # type: ignore[attr-defined]
    run._r.append(instr)  # type: ignore[attr-defined]
    run._r.append(fld_sep)  # type: ignore[attr-defined]
    run._r.append(fld_end)  # type: ignore[attr-defined]


def export_report_docx(
    report: dict[str, object], *, visual_style: str = "monochrome_print"
) -> bytes:
    """Export unlocked, cleanly editable A4 DOCX with left-aligned Page X of Y footer."""
    doc = Document()
    section = doc.sections[0]
    section.page_width = Mm(210)
    section.page_height = Mm(297)
    section.top_margin = Mm(20)
    section.bottom_margin = Mm(20)
    section.left_margin = Mm(20)
    section.right_margin = Mm(20)

    tlp = _format_tlp_label(report.get("classification"))
    rpt_num = str(report.get("report_number") or "TNX-RPT")
    status_str = str(report.get("workflow_status") or "draft").upper()
    ver = int(report.get("version_number") or 1)

    # Shaded, color-coded TLP banner strip at top of Page 1 (unlocked & editable)
    bg_hex, fg_rgb = _TLP_BANNER_COLORS.get(tlp, _TLP_BANNER_COLORS["TLP:AMBER"])
    banner_tbl = doc.add_table(rows=1, cols=1)
    banner_cell = banner_tbl.cell(0, 0)
    _set_cell_shading(banner_cell, bg_hex)
    _prevent_row_split(banner_tbl.rows[0])
    banner_p = banner_cell.paragraphs[0]
    banner_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    banner_r = banner_p.add_run(f"{tlp}  —  HANDLING NOTICE  |  {rpt_num} v{ver}")
    banner_r.bold = True
    banner_r.font.size = Pt(10)
    banner_r.font.color.rgb = fg_rgb

    # Running Header
    header_p = section.header.paragraphs[0]
    header_p.text = f"THREATNEX CTI Report  |  {rpt_num} v{ver}  |  {tlp}"
    header_p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    if header_p.runs:
        header_p.runs[0].font.size = Pt(8)
        header_p.runs[0].font.color.rgb = RGBColor(100, 116, 139)

    # Left-aligned Footer with genuine OOXML PAGE / NUMPAGES fields
    footer_p = section.footer.paragraphs[0]
    footer_p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    r_prefix = footer_p.add_run("Page ")
    r_prefix.font.size = Pt(8)
    r_page = footer_p.add_run()
    r_page.font.size = Pt(8)
    _append_field(r_page, "PAGE")
    r_mid = footer_p.add_run(" of ")
    r_mid.font.size = Pt(8)
    r_total = footer_p.add_run()
    r_total.font.size = Pt(8)
    _append_field(r_total, "NUMPAGES")
    r_note = footer_p.add_run(f"   |   {rpt_num}   |   {status_str}")
    r_note.font.size = Pt(8)
    r_note.font.color.rgb = RGBColor(100, 116, 139)

    # Cover Block
    title_p = doc.add_heading(str(report.get("title") or "Untitled Threat Report"), level=0)
    if title_p.runs:
        title_p.runs[0].font.color.rgb = RGBColor(15, 23, 42)
    if report.get("subtitle"):
        doc.add_paragraph(str(report["subtitle"]))

    meta_tbl = doc.add_table(rows=4, cols=2)
    meta_tbl.style = "Table Grid"
    meta_rows = [
        ("Report Number / Version", f"{rpt_num} (v{ver})"),
        ("Classification / Status", f"{tlp}  |  {status_str}"),
        ("Template / Confidence", f"{report.get('template_key')}  |  {report.get('confidence')}%"),
        (
            "Reporting Period",
            f"{report.get('reporting_period_start') or 'Not Provided'} to "
            f"{report.get('reporting_period_end') or 'Not Provided'}",
        ),
    ]
    for idx, (k, v) in enumerate(meta_rows):
        meta_tbl.cell(idx, 0).text = k
        meta_tbl.cell(idx, 1).text = v

    doc.add_paragraph("")

    # Visuals
    sections = list(report.get("sections") or [])
    evidence = list(report.get("evidence_links") or [])
    vis_cfg = dict(report.get("visuals_config") or {})
    vis = build_visuals_data(sections=sections, evidence_links=evidence, visuals_config=vis_cfg)

    flow_nodes = list(vis["process_flow_nodes"])
    if vis_cfg.get("show_process_flow", True) and flow_nodes:
        doc.add_heading("Kill-Chain / Linear Process Flow", level=2)
        flow_png = render_process_flow_png(flow_nodes, style=visual_style)
        doc.add_picture(io.BytesIO(flow_png), width=Mm(168))

    if vis_cfg.get("show_source_coverage", True):
        doc.add_heading("Evidence Source Coverage", level=2)
        cov_png = render_bar_chart_png(
            "Evidence Citations by Entity Type",
            list(vis["source_coverage"]),
            style=visual_style,
        )
        doc.add_picture(io.BytesIO(cov_png), width=Mm(155))

    # Sections
    for sec in sorted(sections, key=lambda x: int(x.get("order") or 0)):
        if not sec.get("enabled", True):
            continue
        doc.add_heading(str(sec.get("heading") or "Section"), level=1)
        ep_p = doc.add_paragraph()
        ep_r = ep_p.add_run(f"[Epistemic Label: {str(sec.get('epistemic_label') or 'unknown')}]")
        ep_r.italic = True
        ep_r.font.size = Pt(9)
        ep_r.font.color.rgb = RGBColor(71, 85, 105)
        doc.add_paragraph(str(sec.get("body") or "Not Established / Not Available"))

    # Detection Artifacts
    artifacts = list(report.get("detection_artifacts") or [])
    if artifacts:
        doc.add_heading("Detection Engineering Artifacts (Analyst Drafts)", level=1)
        for art in artifacts:
            doc.add_heading(
                f"{str(art.get('artifact_type') or 'rule').upper()}: {art.get('title')}", level=2
            )
            p = doc.add_paragraph()
            r = p.add_run(str(art.get("rule_body") or ""))
            r.font.name = "Courier New"
            r.font.size = Pt(8.5)
            if art.get("notes"):
                doc.add_paragraph(f"Notes: {art['notes']}")

    # Defanged IOC Annexure
    ioc_rows = [
        e for e in evidence if e.get("defanged_indicator_snapshot") or e.get("entity_type") == "ioc"
    ]
    doc.add_heading("Annexure A — Defanged Indicators of Compromise", level=1)
    if not ioc_rows:
        doc.add_paragraph("No defanged IOC indicators attached.")
    else:
        ioc_tbl = doc.add_table(rows=1, cols=4)
        ioc_tbl.style = "Table Grid"
        _mark_header_row(ioc_tbl.rows[0])
        _prevent_row_split(ioc_tbl.rows[0])
        for i, h in enumerate(["Citation", "Defanged Indicator", "Source", "Epistemic"]):
            ioc_tbl.rows[0].cells[i].text = h
        for e in ioc_rows:
            raw_ind = str(e.get("defanged_indicator_snapshot") or e.get("title_snapshot") or "")
            safe_ind = (
                _defang_indicator(raw_ind)
                if not e.get("defanged_indicator_snapshot")
                or re.search(r"https?://", raw_ind, flags=re.IGNORECASE)
                else raw_ind
            )
            tr = ioc_tbl.add_row()
            _prevent_row_split(tr)
            row = tr.cells
            row[0].text = str(e.get("citation_key") or "")
            row[1].text = safe_ind
            row[2].text = _defang_prose_urls(str(e.get("source_name_snapshot") or ""))
            row[3].text = str(e.get("epistemic_label") or "")

    # Evidence & Provenance Appendix
    doc.add_heading("Appendix B — Evidence & Provenance Ledger", level=1)
    if not evidence:
        doc.add_paragraph("Not Established — No provenance citations attached.")
    else:
        ev_tbl = doc.add_table(rows=1, cols=5)
        ev_tbl.style = "Table Grid"
        _mark_header_row(ev_tbl.rows[0])
        _prevent_row_split(ev_tbl.rows[0])
        for i, h in enumerate(["Key", "Type", "Title / Snapshot", "Source", "Observed"]):
            ev_tbl.rows[0].cells[i].text = h
        for e in evidence:
            tr = ev_tbl.add_row()
            _prevent_row_split(tr)
            row = tr.cells
            row[0].text = str(e.get("citation_key") or "")
            row[1].text = str(e.get("entity_type") or "")
            row[2].text = _defang_prose_urls(str(e.get("title_snapshot") or ""))
            row[3].text = _defang_prose_urls(str(e.get("source_name_snapshot") or ""))
            row[4].text = str(e.get("observed_at_snapshot") or "Not Provided")

    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()


class _LeftNumberedCanvas(rl_canvas.Canvas):
    def __init__(self, *args: object, report_number: str = "", **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self._saved_page_states: list[dict[str, object]] = []
        self._report_number = report_number

    def showPage(self) -> None:  # noqa: N802
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        total = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.setFont("Helvetica", 8)
            self.setFillColor(colors.HexColor("#64748B"))
            # Left-aligned footer Page X of Y
            self.drawString(
                18 * mm,
                12 * mm,
                f"Page {self._pageNumber} of {total}   |   {self._report_number}",
            )
            self.drawString(18 * mm, 286 * mm, f"THREATNEX CTI Report  |  {self._report_number}")
            super().showPage()
        super().save()


def export_report_pdf(
    report: dict[str, object], *, visual_style: str = "monochrome_print"
) -> bytes:
    """Export A4 PDF with left-aligned Page X of Y footer using pure-Python reportlab."""
    buf = io.BytesIO()
    rpt_num = str(report.get("report_number") or "TNX-RPT")
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=20 * mm,
        bottomMargin=20 * mm,
    )
    styles = getSampleStyleSheet()
    title_st = ParagraphStyle("tnx_title", parent=styles["Title"], alignment=0, fontSize=18)
    h1_st = ParagraphStyle("tnx_h1", parent=styles["Heading2"], spaceBefore=10, spaceAfter=4)
    body_st = ParagraphStyle("tnx_body", parent=styles["BodyText"], fontSize=9.5, leading=13)
    mono_st = ParagraphStyle(
        "tnx_mono", parent=styles["BodyText"], fontName="Courier", fontSize=8, leading=10
    )

    tlp = str(report.get("classification") or "tlp_amber").replace("_", ":").upper()
    status_str = str(report.get("workflow_status") or "draft").upper()
    ver = int(report.get("version_number") or 1)

    story: list[object] = [
        Paragraph(html.escape(str(report.get("title") or "Threat Report")), title_st),
        Paragraph(
            f"<b>{html.escape(rpt_num)}</b> v{ver} | {html.escape(tlp)} | "
            f"{html.escape(status_str)} | Confidence: {int(report.get('confidence') or 0)}%",
            body_st,
        ),
        Spacer(1, 8),
    ]

    sections = list(report.get("sections") or [])
    evidence = list(report.get("evidence_links") or [])
    vis_cfg = dict(report.get("visuals_config") or {})
    vis = build_visuals_data(sections=sections, evidence_links=evidence, visuals_config=vis_cfg)

    if vis_cfg.get("show_process_flow", True):
        flow_png = render_process_flow_png(list(vis["process_flow_nodes"]), style=visual_style)
        story.append(RLImage(io.BytesIO(flow_png), width=170 * mm, height=29 * mm))
        story.append(Spacer(1, 6))

    for sec in sorted(sections, key=lambda x: int(x.get("order") or 0)):
        if not sec.get("enabled", True):
            continue
        story.append(Paragraph(html.escape(str(sec.get("heading") or "Section")), h1_st))
        story.append(
            Paragraph(
                f"<i>[Epistemic: {html.escape(str(sec.get('epistemic_label') or 'unknown'))}]</i>",
                body_st,
            )
        )
        safe_body = html.escape(str(sec.get("body") or "Not Established / Not Available")).replace(
            "\n", "<br/>"
        )
        story.append(Paragraph(safe_body, body_st))

    artifacts = list(report.get("detection_artifacts") or [])
    if artifacts:
        story.append(Paragraph("Detection Artifacts (Analyst Drafts)", h1_st))
        for art in artifacts:
            story.append(
                Paragraph(
                    f"<b>{html.escape(str(art.get('artifact_type') or '').upper())}: "
                    f"{html.escape(str(art.get('title') or ''))}</b>",
                    body_st,
                )
            )
            story.append(
                Paragraph(
                    html.escape(str(art.get("rule_body") or "")).replace("\n", "<br/>"), mono_st
                )
            )

    story.append(Paragraph("Evidence &amp; Provenance Appendix", h1_st))
    if not evidence:
        story.append(Paragraph("Not Established — No provenance citations attached.", body_st))
    else:
        data = [["Key", "Type", "Title", "Source", "Observed"]]
        for e in evidence:
            data.append(
                [
                    str(e.get("citation_key") or ""),
                    str(e.get("entity_type") or ""),
                    _defang_prose_urls(str(e.get("title_snapshot") or ""))[:60],
                    _defang_prose_urls(str(e.get("source_name_snapshot") or ""))[:28],
                    str(e.get("observed_at_snapshot") or "Not Provided")[:20],
                ]
            )
        tbl = Table(data, colWidths=[16 * mm, 28 * mm, 64 * mm, 34 * mm, 30 * mm])
        tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E2E8F0")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#94A3B8")),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(tbl)

    def _canvas_factory(*args: object, **kwargs: object) -> _LeftNumberedCanvas:
        return _LeftNumberedCanvas(*args, report_number=rpt_num, **kwargs)

    doc.build(story, canvasmaker=_canvas_factory)
    return buf.getvalue()


def export_report_html(
    report: dict[str, object], *, visual_style: str = "monochrome_print"
) -> bytes:
    """Export self-contained print-friendly A4 HTML with strict html.escape everywhere."""
    sections = list(report.get("sections") or [])
    evidence = list(report.get("evidence_links") or [])
    artifacts = list(report.get("detection_artifacts") or [])
    vis_cfg = dict(report.get("visuals_config") or {})
    vis = build_visuals_data(sections=sections, evidence_links=evidence, visuals_config=vis_cfg)

    accent = "#0F766E" if visual_style == "color_ops" else "#111827"
    title = html.escape(str(report.get("title") or "Threat Report"))
    rpt_num = html.escape(str(report.get("report_number") or "TNX-RPT"))
    tlp = html.escape(_format_tlp_label(report.get("classification")))
    status_str = html.escape(str(report.get("workflow_status") or "draft").upper())
    ver = int(report.get("version_number") or 1)

    svg_flow = (
        render_process_flow_svg(list(vis["process_flow_nodes"]), style=visual_style)
        if vis_cfg.get("show_process_flow", True)
        else ""
    )

    sec_html = []
    for sec in sorted(sections, key=lambda x: int(x.get("order") or 0)):
        if not sec.get("enabled", True):
            continue
        ep_safe = html.escape(str(sec.get("epistemic_label") or "unknown"))
        body_safe = html.escape(str(sec.get("body") or "Not Established / Not Available"))
        sec_html.append(
            "<section>"
            f"<h2>{html.escape(str(sec.get('heading') or 'Section'))}</h2>"
            f"<p class='meta'>Epistemic: {ep_safe}</p>"
            f"<pre class='prose'>{body_safe}</pre>"
            "</section>"
        )

    art_html = []
    for art in artifacts:
        art_html.append(
            f"<h3>{html.escape(str(art.get('artifact_type') or '').upper())}: "
            f"{html.escape(str(art.get('title') or ''))}</h3>"
            f"<pre class='code'>{html.escape(str(art.get('rule_body') or ''))}</pre>"
        )

    ev_rows = []
    for e in evidence:
        ev_rows.append(
            "<tr>"
            f"<td>{html.escape(str(e.get('citation_key') or ''))}</td>"
            f"<td>{html.escape(str(e.get('entity_type') or ''))}</td>"
            f"<td>{html.escape(_defang_prose_urls(str(e.get('title_snapshot') or '')))}</td>"
            f"<td>{html.escape(_defang_prose_urls(str(e.get('source_name_snapshot') or '')))}</td>"
            f"<td>{html.escape(str(e.get('observed_at_snapshot') or 'Not Provided'))}</td>"
            "</tr>"
        )

    doc = (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>{title} — {rpt_num}</title>"
        "<style>"
        "body{"
        "font-family:system-ui,sans-serif;max-width:820px;margin:24px auto;"
        "padding:0 20px;color:#0f172a;line-height:1.5}"
        f"header{{border-bottom:3px solid {accent};padding-bottom:12px;margin-bottom:20px}}"
        "h1{margin:0 0 6px;font-size:24px}"
        "h2{font-size:16px;margin:20px 0 6px;border-bottom:1px solid #cbd5e1;padding-bottom:4px}"
        ".meta{font-size:12px;color:#475569;margin:2px 0 8px}"
        ".prose{white-space:pre-wrap;font-family:inherit;font-size:13px;margin:0}"
        ".code{background:#f1f5f9;border:1px solid #cbd5e1;padding:10px;"
        "font-family:monospace;font-size:12px;overflow-x:auto}"
        "table{width:100%;border-collapse:collapse;font-size:12px;margin-top:8px}"
        "th,td{border:1px solid #cbd5e1;padding:6px 8px;text-align:left;vertical-align:top}"
        "th{background:#f1f5f9}"
        "@media print{body{margin:0;max-width:none}}"
        "</style></head><body>"
        f"<header><h1>{title}</h1>"
        f"<p class='meta'>{rpt_num} v{ver} &middot; {tlp} &middot; {status_str}</p></header>"
        f"{svg_flow}"
        f"{''.join(sec_html)}"
        f"{('<h2>Detection Artifacts</h2>' + ''.join(art_html)) if art_html else ''}"
        "<h2>Evidence &amp; Provenance Appendix</h2>"
        + (
            "<table><thead><tr><th>Key</th><th>Type</th><th>Title</th><th>Source</th><th>Observed</th></tr></thead>"
            f"<tbody>{''.join(ev_rows)}</tbody></table>"
            if ev_rows
            else "<p class='meta'>Not Established — No provenance citations attached.</p>"
        )
        + "</body></html>"
    )
    return doc.encode("utf-8")
