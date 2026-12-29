from __future__ import annotations

import pytest

from app.modules.feeds.fetcher import MAX_GOV_ADVISORY_BYTES, MAX_RESPONSE_BYTES
from app.modules.feeds.parsers import FeedParseError, parse_feed_payload
from app.modules.sources.presets import PUBLIC_SOURCE_PRESETS


def test_html_response_gives_clear_error_not_xxe() -> None:
    html_body = b"<!DOCTYPE html><html><body>Hello</body></html>"
    with pytest.raises(FeedParseError, match="Endpoint returned HTML instead of RSS/Atom XML"):
        parse_feed_payload(
            html_body,
            source_url="https://cyware.com/news",
            source_type="rss",
            content_type="text/html; charset=utf-8",
        )


def test_rss_with_doctype_inside_cdata_parses_cleanly() -> None:
    xml_body = b"""<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0">
      <channel>
        <title>Threat Research</title>
        <item>
          <title>Sample Advisory</title>
          <link>https://example.org/advisory-1</link>
          <description><![CDATA[Snippet mentions <!DOCTYPE html> safely.]]></description>
        </item>
      </channel>
    </rss>"""
    items = parse_feed_payload(
        xml_body,
        source_url="https://example.org/feed.xml",
        source_type="rss",
        content_type="application/rss+xml",
    )
    assert len(items) == 1
    assert items[0].title == "Sample Advisory"


def test_xml_prolog_xxe_doctype_entity_still_blocked() -> None:
    xxe_body = b"""<?xml version="1.0"?>
    <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
    <rss version="2.0"><channel><title>&xxe;</title></channel></rss>"""
    with pytest.raises(FeedParseError, match="DOCTYPE and ENTITY declarations are forbidden"):
        parse_feed_payload(
            xxe_body,
            source_url="https://example.org/bad.xml",
            source_type="rss",
            content_type="application/xml",
        )


def test_quarantined_presets_and_gov_byte_cap() -> None:
    by_name = {p["name"]: p for p in PUBLIC_SOURCE_PRESETS}
    for name in (
        "Cyware News",
        "Abuse.ch",
        "MalwareBazaar",
        "AlienVault OTX",
        "GreyNoise Community",
        "CVE.org",
    ):
        assert by_name[name]["source_type"] == "manual", f"{name} should be manual"
    assert MAX_RESPONSE_BYTES == 10 * 1024 * 1024
    assert MAX_GOV_ADVISORY_BYTES == 12 * 1024 * 1024
