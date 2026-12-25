from __future__ import annotations

import html
import io
from collections import Counter

from PIL import Image, ImageDraw


def build_visuals_data(
    *,
    sections: list[dict[str, object]],
    evidence_links: list[dict[str, object]],
    visuals_config: dict[str, object],
) -> dict[str, object]:
    """Build deterministic, evidence-derived chart specs with zero fabricated values."""
    enabled_sections = [s for s in sections if s.get("enabled", True)]
    by_entity = Counter(str(e.get("entity_type") or "unknown") for e in evidence_links)
    by_epistemic = Counter(str(e.get("epistemic_label") or "unknown") for e in evidence_links)
    dated_events = [
        {
            "citation_key": str(e.get("citation_key") or ""),
            "title": str(e.get("title_snapshot") or "")[:90],
            "date": str(e.get("observed_at_snapshot")),
        }
        for e in evidence_links
        if e.get("observed_at_snapshot")
    ]
    dated_events.sort(key=lambda x: x["date"])

    explicit_stages = visuals_config.get("kill_chain_stages")
    if isinstance(explicit_stages, list) and explicit_stages:
        flow_nodes = [
            {"label": str(stage)[:28], "key": f"stage-{idx + 1}"}
            for idx, stage in enumerate(explicit_stages[:6])
            if str(stage).strip()
        ]
    else:
        flow_nodes = [
            {
                "label": str(s.get("heading") or s.get("key") or "Section")[:28],
                "key": str(s.get("key")),
            }
            for s in enabled_sections[:6]
        ]
    return {
        "style": str(visuals_config.get("style") or "monochrome_print"),
        "has_evidence": len(evidence_links) > 0,
        "evidence_count": len(evidence_links),
        "process_flow_nodes": flow_nodes,
        "source_coverage": [{"label": k, "count": v} for k, v in sorted(by_entity.items())],
        "epistemic_distribution": [
            {"label": k, "count": v} for k, v in sorted(by_epistemic.items())
        ],
        "timeline_events": dated_events,
    }


def render_process_flow_png(
    nodes: list[dict[str, object]], *, style: str = "monochrome_print"
) -> bytes:
    """Render crisp linear process-flow diagram PNG (high-contrast B&W or restrained teal)."""
    width, height = 1000, 170
    bg = (255, 255, 255)
    is_color = style == "color_ops"
    border = (15, 118, 110) if is_color else (17, 24, 39)
    fill = (240, 253, 250) if is_color else (248, 250, 252)
    text_col = (15, 23, 42)
    arrow_col = (15, 118, 110) if is_color else (30, 41, 59)

    img = Image.new("RGB", (width, height), bg)
    draw = ImageDraw.Draw(img)

    if not nodes:
        draw.rectangle([20, 35, width - 20, height - 35], outline=border, width=2, fill=fill)
        draw.text(
            (40, 76), "Not Established — Insufficient Evidence for Process Flow", fill=text_col
        )
    else:
        count = min(len(nodes), 6)
        margin = 24
        gap = 22
        box_w = int((width - 2 * margin - gap * (count - 1)) / count)
        y1, y2 = 42, 128
        for i in range(count):
            x1 = margin + i * (box_w + gap)
            x2 = x1 + box_w
            draw.rectangle([x1, y1, x2, y2], outline=border, width=2, fill=fill)
            lbl = str(nodes[i].get("label") or "")[:20]
            draw.text((x1 + 10, y1 + 14), f"{i + 1}.", fill=border)
            draw.text((x1 + 10, y1 + 38), lbl, fill=text_col)
            if i < count - 1:
                ax1 = x2 + 2
                ax2 = x2 + gap - 2
                ay = (y1 + y2) // 2
                draw.line([ax1, ay, ax2, ay], fill=arrow_col, width=2)
                draw.polygon([(ax2, ay), (ax2 - 6, ay - 5), (ax2 - 6, ay + 5)], fill=arrow_col)

    draw.text(
        (24, 142),
        "Source: Linked THREATNEX Report Structure (No fabricated nodes)",
        fill=(71, 85, 105),
    )
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def render_bar_chart_png(
    title: str,
    series: list[dict[str, object]],
    *,
    style: str = "monochrome_print",
) -> bytes:
    """Render deterministic horizontal bar chart PNG solely from evidence counts."""
    width, height = 900, max(160, 80 + max(len(series), 1) * 34)
    img = Image.new("RGB", (width, height), (255, 255, 255))
    draw = ImageDraw.Draw(img)
    is_color = style == "color_ops"
    bar_col = (15, 118, 110) if is_color else (30, 41, 59)
    text_col = (15, 23, 42)
    draw.text((20, 14), title, fill=text_col)

    if not series:
        draw.rectangle([20, 46, width - 20, height - 30], outline=(100, 116, 139), width=1)
        draw.text((36, 76), "Not Established — No linked evidence records", fill=(71, 85, 105))
    else:
        max_val = max(int(s.get("count") or 0) for s in series) or 1
        y = 50
        for item in series:
            lbl = str(item.get("label") or "")[:24]
            cnt = int(item.get("count") or 0)
            draw.text((20, y + 4), lbl, fill=text_col)
            bar_x = 240
            max_bar_w = width - bar_x - 70
            bar_w = max(4, int((cnt / max_val) * max_bar_w)) if cnt > 0 else 0
            if bar_w:
                draw.rectangle([bar_x, y, bar_x + bar_w, y + 20], fill=bar_col)
            draw.text((bar_x + bar_w + 10, y + 4), str(cnt), fill=text_col)
            y += 32

    draw.text(
        (20, height - 22),
        "Derived strictly from attached provenance citations.",
        fill=(100, 116, 139),
    )
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def render_process_flow_svg(
    nodes: list[dict[str, object]], *, style: str = "monochrome_print"
) -> str:
    """Render safe escaped inline SVG linear diagram for HTML export."""
    stroke = "#0F766E" if style == "color_ops" else "#111827"
    fill = "#F0FDFA" if style == "color_ops" else "#F8FAFC"
    if not nodes:
        return (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 90" width="100%">'
            f'<rect x="10" y="15" width="800" height="60" rx="6" fill="{fill}" stroke="{stroke}" />'
            '<text x="26" y="50" font-size="13" fill="#334155">'
            "Not Established — Insufficient Evidence for Process Flow</text></svg>"
        )
    count = min(len(nodes), 6)
    gap = 18
    margin = 12
    box_w = int((820 - 2 * margin - gap * (count - 1)) / count)
    parts = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 110" width="100%">']
    for i in range(count):
        x = margin + i * (box_w + gap)
        lbl = html.escape(str(nodes[i].get("label") or "")[:20])
        parts.append(
            f'<rect x="{x}" y="18" width="{box_w}" height="64" rx="5" '
            f'fill="{fill}" stroke="{stroke}" stroke-width="1.5" />'
        )
        parts.append(
            f'<text x="{x + 8}" y="38" font-size="10" font-weight="bold" fill="{stroke}">'
            f"{i + 1}.</text>"
        )
        parts.append(f'<text x="{x + 8}" y="58" font-size="11" fill="#0F172A">{lbl}</text>')
        if i < count - 1:
            ax1 = x + box_w + 2
            ax2 = x + box_w + gap - 2
            parts.append(
                f'<line x1="{ax1}" y1="50" x2="{ax2}" y2="50" '
                f'stroke="{stroke}" stroke-width="1.5" />'
            )
    parts.append("</svg>")
    return "".join(parts)
