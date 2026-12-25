from __future__ import annotations

import json
from datetime import UTC, datetime
from uuid import uuid4

from app.db.models import IOC
from app.modules.enrichment.providers import TIMEOUT_SECONDS
from app.modules.ioc_classification.engine import classify_ioc
from app.modules.ioc_imports.parser import extract_cves
from app.modules.iocs.service import render_iocs_csv, render_iocs_json, render_iocs_txt


def _sample_ioc() -> IOC:
    now = datetime.now(UTC)
    return IOC(
        id=uuid4(),
        organization_id=uuid4(),
        ioc_type="url",
        raw_value="https://evil.example/a",
        normalized_value="https://evil.example/a",
        defanged_value="hxxps://evil[.]example/a",
        status="active",
        severity="high",
        confidence=80,
        classification="tlp_amber",
        epistemic_label="source_claim",
        source_name="=CMD|' /C calc'!A0",
        sighting_count=2,
        tags=["phish"],
        first_seen_at=now,
        last_seen_at=now,
        description="test",
    )


def test_m19_multi_format_export_defang_and_csv_formula_guard() -> None:
    row = _sample_ioc()
    csv_defanged = render_iocs_csv([row], defang=True)
    assert "hxxps://evil[.]example/a" in csv_defanged
    assert "'=CMD|" in csv_defanged

    csv_refanged = render_iocs_csv([row], defang=False)
    assert "https://evil.example/a" in csv_refanged

    js = json.loads(render_iocs_json([row], defang=True))
    assert len(js) == 1
    assert js[0]["value"] == "hxxps://evil[.]example/a"
    assert js[0]["defanged"] is True

    txt_refanged = render_iocs_txt([row], defang=False)
    assert txt_refanged == "https://evil.example/a"


def test_m20_extract_cves_deduplicates_and_uppercases() -> None:
    raw = "Saw cve-2025-12345 and CVE-2025-12345 plus cve-2026-9999 in alert."
    assert extract_cves(raw) == ["CVE-2025-12345", "CVE-2026-9999"]


def test_m21_offline_heuristics_risk_score_verdict_and_rule_hits() -> None:
    internal = classify_ioc("intranet.corp.local")
    assert internal.network_scope == "private"
    assert internal.is_routable is False
    assert internal.metadata["classification_verdict"] == "benign_internal"

    abuse = classify_ioc("a.b.c.d.randomname123456.top")
    codes = {w["code"] for w in abuse.warnings}
    assert "high_abuse_tld" in codes
    assert "excessive_subdomains" in codes
    assert isinstance(abuse.metadata["risk_score"], int)
    assert abuse.metadata["risk_score"] >= 30
    assert abuse.metadata["classification_verdict"] in {"suspicious", "high_risk"}
    hits = abuse.metadata["rule_hits"]
    assert isinstance(hits, list) and len(hits) >= 2

    ip_url = classify_ioc("http://8.8.8.8:8443/drop.exe")
    assert ip_url.ioc_subtype == "url_with_ip_host"
    assert ip_url.metadata["risk_score"] >= 45
    assert ip_url.metadata["classification_verdict"] == "high_risk"

    doc_url = classify_ioc("http://203.0.113.9:8443/drop.exe")
    assert doc_url.network_scope == "reserved"
    assert doc_url.metadata["classification_verdict"] == "benign_internal"


def test_m22_default_timeout_is_five_seconds() -> None:
    assert TIMEOUT_SECONDS == 5.0
