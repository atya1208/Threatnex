from __future__ import annotations

import io

from docx import Document
from docx.oxml.ns import qn

from app.modules.reports.exporters import export_report_docx
from app.modules.reports.templates import get_template


def _sample_report() -> dict[str, object]:
    return {
        "report_number": "TNX-RPT-2026-0042",
        "version_number": 2,
        "title": "Executive Ransomware Briefing",
        "subtitle": "Plain-English CTI Brief",
        "classification": "tlp_amber_strict",
        "workflow_status": "approved",
        "template_key": "plain_english_cti_briefing",
        "confidence": 80,
        "sections": [
            {
                "key": "exec_summary",
                "heading": "Executive Summary",
                "body": "Observed activity targeting internet-facing gateways.",
                "epistemic_label": "analyst_assessment",
                "enabled": True,
                "order": 0,
            }
        ],
        "visuals_config": {
            "style": "monochrome_print",
            "show_process_flow": True,
            "show_source_coverage": True,
            "kill_chain_stages": ["Initial Access", "Execution", "C2", "Impact"],
        },
        "evidence_links": [
            {
                "citation_key": "[E1]",
                "entity_type": "ioc",
                "title_snapshot": "http://evil.example.com/dropper",
                "source_name_snapshot": "Sensor Feed http://bad.example.org",
                "defanged_indicator_snapshot": None,
                "epistemic_label": "observed_fact",
                "observed_at_snapshot": "2026-12-20T00:00:00Z",
            }
        ],
        "detection_artifacts": [],
    }


def test_p2_docx_tlp_banner_footer_fields_repeating_headers_defang_and_diagram() -> None:
    raw_bytes = export_report_docx(_sample_report(), visual_style="monochrome_print")
    doc = Document(io.BytesIO(raw_bytes))

    # Shaded TLP banner at top of Page 1
    assert len(doc.tables) >= 4  # banner, meta, IOC annexure, evidence appendix
    banner_text = doc.tables[0].cell(0, 0).text
    assert "TLP:AMBER+STRICT" in banner_text

    # Left-aligned OOXML PAGE / NUMPAGES footer fields
    footer_xml = doc.sections[0].footer._element.xml
    assert " PAGE " in footer_xml
    assert " NUMPAGES " in footer_xml

    # Repeating header row (w:tblHeader) on IOC & Evidence tables
    ioc_tbl = doc.tables[2]
    ev_tbl = doc.tables[3]
    assert ioc_tbl.rows[0]._tr.trPr.find(qn("w:tblHeader")) is not None
    assert ev_tbl.rows[0]._tr.trPr.find(qn("w:tblHeader")) is not None

    # Guaranteed defang safety even without defanged_indicator_snapshot
    full_xml = doc.element.xml
    assert "http://evil.example.com" not in full_xml
    assert "hxxp://evil[.]example[.]com" in full_xml
    assert "hxxp://bad[.]example[.]org" in full_xml

    # Process-flow PNG + coverage PNG embedded in document relationships
    image_rels = [r for r in doc.part.rels.values() if "image" in r.reltype]
    assert len(image_rels) >= 2


def test_p2_plain_english_cti_briefing_template_exists() -> None:
    tpl = get_template("plain_english_cti_briefing")
    assert tpl is not None
    headings = [s.heading for s in tpl.sections]
    assert headings == [
        "Executive Summary",
        "Threat & Actor Overview",
        "Kill-Chain / Attack Flow",
        "Impact & Exposure",
        "Defanged IOCs",
        "Actionable Mitigations",
    ]
