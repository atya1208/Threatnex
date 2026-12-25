from __future__ import annotations

import csv
import html
import io
import re
from datetime import UTC, datetime
from typing import Any

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Inches, Pt, RGBColor

DEFAULT_ATTRIBUTION_CAVEAT = (
    "IP geolocation, hosting location, or regional keywords alone do not confirm "
    "threat actor nationality, campaign attribution, or confirmed targeting."
)

_URL_RE = re.compile(r"\b(https?://[^\s<>'\"]+)", re.IGNORECASE)
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

_TLP_COLORS: dict[str, str] = {
    "tlp_clear": "F1F5F9",
    "tlp_green": "DCFCE7",
    "tlp_amber": "FEF3C7",
    "tlp_amber_strict": "FDE68A",
    "tlp_red": "FEE2E2",
    "unclassified": "E2E8F0",
}


def defang_text(value: object) -> str:
    """Ensure URLs and common dotted indicators stay defanged and non-clickable."""
    text = str(value or "")

    def _repl(match: re.Match[str]) -> str:
        raw = match.group(1)
        scheme_fixed = re.sub(r"^https://", "hxxps://", raw, flags=re.IGNORECASE)
        scheme_fixed = re.sub(r"^http://", "hxxp://", scheme_fixed, flags=re.IGNORECASE)
        return scheme_fixed.replace(".", "[.]")

    return _URL_RE.sub(_repl, text)


def sanitize_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula injection while keeping indicators defanged."""
    text = defang_text(value)
    if text and text[0] in _FORMULA_PREFIXES:
        return f"'{text}"
    return text


def _append_page_field(paragraph: Any) -> None:
    run_prefix = paragraph.add_run("Page ")
    run_prefix.font.size = Pt(9)
    run_prefix.font.color.rgb = RGBColor(0x47, 0x55, 0x69)

    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = " PAGE "
    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")

    run_field = paragraph.add_run()
    run_field.font.size = Pt(9)
    run_field._r.append(fld_begin)
    run_field._r.append(instr)
    run_field._r.append(fld_end)


def render_plain_english_briefing_docx(
    *,
    title: str,
    report_number: str,
    classification: str,
    geo_tier: str,
    confidence_level: str,
    executive_summary: str,
    key_findings: list[str],
    evidence_refs: list[dict[str, Any]],
    defanged_iocs: list[dict[str, Any]],
    attribution_caveat: str | None = None,
    intelligence_gaps: list[str] | None = None,
    recommended_actions: list[str] | None = None,
) -> bytes:
    """Generate an unlocked, fully editable plain-English CTI briefing DOCX."""
    doc = Document()

    for section in doc.sections:
        section.top_margin = Inches(0.75)
        section.bottom_margin = Inches(0.75)
        section.left_margin = Inches(0.75)
        section.right_margin = Inches(0.75)
        footer_p = section.footer.paragraphs[0]
        footer_p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        _append_page_field(footer_p)

    # TLP Banner (normal editable 1x1 table, zero frames/textboxes/protection).
    tlp_key = (classification or "unclassified").strip().lower()
    tlp_label = tlp_key.replace("_", ":").upper()
    banner = doc.add_table(rows=1, cols=1)
    banner.autofit = True
    cell = banner.cell(0, 0)
    fill = _TLP_COLORS.get(tlp_key, "E2E8F0")
    cell._tc.get_or_add_tcPr().append(parse_xml(f'<w:shd {nsdecls("w")} w:fill="{fill}"/>'))
    bp = cell.paragraphs[0]
    bp.alignment = WD_ALIGN_PARAGRAPH.LEFT
    br = bp.add_run(
        f"{tlp_label}  |  Geographic Priority: {geo_tier}  |  "
        f"Confidence: {confidence_level.upper()}  |  Ref: {report_number}"
    )
    br.bold = True
    br.font.size = Pt(10)

    doc.add_heading(defang_text(title), level=1)
    meta_p = doc.add_paragraph()
    meta_p.add_run(
        f"Generated: {datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}  |  "
        "Editable Plain-English Briefing (All indicators defanged)"
    ).font.size = Pt(9)

    doc.add_heading("1. Executive Summary", level=2)
    doc.add_paragraph(
        defang_text(executive_summary)
        or "Not established from currently available evidence. Analyst review required."
    )

    doc.add_heading("2. Key Findings & Evidence References", level=2)
    if key_findings:
        for finding in key_findings:
            doc.add_paragraph(defang_text(finding), style="List Bullet")
    else:
        doc.add_paragraph("No verified findings attached yet.")

    if evidence_refs:
        ev_table = doc.add_table(rows=1, cols=3)
        ev_table.autofit = True
        hdr = ev_table.rows[0].cells
        hdr[0].text = "Citation"
        hdr[1].text = "Source"
        hdr[2].text = "Summary"
        for ev in evidence_refs:
            row = ev_table.add_row().cells
            row[0].text = defang_text(ev.get("citation_key") or "S")
            row[1].text = defang_text(ev.get("source_type") or "record")
            row[2].text = defang_text(ev.get("label") or ev.get("summary") or "")

    doc.add_heading("3. Defanged Indicators Table", level=2)
    if defanged_iocs:
        ioc_table = doc.add_table(rows=1, cols=4)
        ioc_table.autofit = True
        ihdr = ioc_table.rows[0].cells
        ihdr[0].text = "Type"
        ihdr[1].text = "Defanged Indicator"
        ihdr[2].text = "TLP"
        ihdr[3].text = "Notes"
        for item in defanged_iocs:
            row = ioc_table.add_row().cells
            row[0].text = defang_text(item.get("type") or "observable")
            row[1].text = defang_text(item.get("value") or "")
            row[2].text = defang_text(item.get("tlp") or tlp_label)
            row[3].text = defang_text(item.get("notes") or "")
    else:
        doc.add_paragraph("No shareable indicators included under current TLP/visibility gates.")

    doc.add_heading("4. Attribution Caveats & Confidence", level=2)
    doc.add_paragraph(f"Analytical Confidence: {confidence_level.upper()}")
    doc.add_paragraph(defang_text(attribution_caveat or DEFAULT_ATTRIBUTION_CAVEAT))

    doc.add_heading("5. Intelligence Gaps", level=2)
    gaps = intelligence_gaps or [
        "Missing corroborating endpoint/network telemetry and victim-side confirmation."
    ]
    for gap in gaps:
        doc.add_paragraph(defang_text(gap), style="List Bullet")

    doc.add_heading("6. Recommended Defensive Actions", level=2)
    actions = recommended_actions or [
        "Monitor logs for referenced defanged indicators and validate detection rules in a lab.",
        "Review MFA, conditional access, and phishing-reporting controls for exposed portals.",
    ]
    for act in actions:
        doc.add_paragraph(defang_text(act), style="List Bullet")

    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def render_defanged_watchlist_csv(rows: list[dict[str, Any]]) -> str:
    """Render an air-gapped, formula-injection-safe CSV of watchlist/asset records."""
    fieldnames = ["asset_code", "asset_type", "value", "criticality", "geo_tier", "owner_team"]
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=fieldnames)
    writer.writeheader()
    for row in rows:
        writer.writerow({k: sanitize_csv_cell(row.get(k, "")) for k in fieldnames})
    return out.getvalue()


def render_linear_bw_kill_chain_svg(*, title: str, steps: list[str]) -> str:
    """Render a self-contained high-contrast B/W linear process SVG (zero external URLs)."""
    clean_steps = [defang_text(s)[:42] for s in steps if str(s).strip()][:8]
    if not clean_steps:
        clean_steps = ["1. Intake", "2. Triage", "3. Hunt", "4. Assess", "5. Report"]

    box_w = 160
    box_h = 58
    gap = 28
    pad_x = 24
    width = pad_x * 2 + len(clean_steps) * box_w + (len(clean_steps) - 1) * gap
    height = 132
    y_box = 48

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-label="{html.escape(title)}">',
        f'<rect width="{width}" height="{height}" fill="#FFFFFF" stroke="#000000" '
        f'stroke-width="2"/>',
        f'<text x="{pad_x}" y="28" font-family="Arial, Helvetica, sans-serif" '
        f'font-size="14" font-weight="bold" fill="#000000">'
        f"{html.escape(defang_text(title))}</text>",
    ]
    for idx, label in enumerate(clean_steps):
        x = pad_x + idx * (box_w + gap)
        parts.append(
            f'<rect x="{x}" y="{y_box}" width="{box_w}" height="{box_h}" rx="4" '
            f'fill="#FFFFFF" stroke="#000000" stroke-width="2"/>'
        )
        parts.append(
            f'<text x="{x + box_w // 2}" y="{y_box + 34}" text-anchor="middle" '
            f'font-family="Arial, Helvetica, sans-serif" font-size="12" fill="#000000">'
            f"{html.escape(label)}</text>"
        )
        if idx < len(clean_steps) - 1:
            ax1 = x + box_w + 2
            ax2 = x + box_w + gap - 6
            ay = y_box + box_h // 2
            parts.append(
                f'<line x1="{ax1}" y1="{ay}" x2="{ax2}" y2="{ay}" '
                f'stroke="#000000" stroke-width="2"/>'
            )
            parts.append(
                f'<polygon points="{ax2},{ay - 5} {ax2 + 6},{ay} {ax2},{ay + 5}" fill="#000000"/>'
            )
    parts.append("</svg>")
    return "\n".join(parts)
