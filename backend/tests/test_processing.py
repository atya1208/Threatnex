from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import IntelligenceItem, IntelligenceSource, User, UserSession
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    get_auth_db_session,
    get_current_session,
    require_csrf,
)
from app.modules.feeds.service import ingest_source
from app.modules.processing.normalizer import PROCESSOR_VERSION, process_content
from app.modules.processing.service import apply_processing_to_item, run_batch_processing
from app.modules.security.crypto import hash_token_sha256

processing_router = importlib.import_module("app.modules.processing.router")
processing_service = importlib.import_module("app.modules.processing.service")
feeds_service = importlib.import_module("app.modules.feeds.service")


def _build_client(role: str) -> tuple[TestClient, User, UserSession]:
    org_id = uuid4()
    user = User(
        id=uuid4(),
        organization_id=org_id,
        email=f"{role}@threatnex.local",
        display_name=role.title(),
        role=role,
        is_active=True,
        created_at=datetime.now(UTC),
    )
    sess = UserSession(
        id=uuid4(),
        user_id=user.id,
        organization_id=org_id,
        token_hash=hash_token_sha256("tok"),
        csrf_token_hash=hash_token_sha256("valid-csrf"),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    fake_db = MagicMock()
    manager = MagicMock(spec=DatabaseManager)
    manager.is_configured = True
    manager.create_session.return_value = fake_db
    manager.initialize.return_value = None
    manager.dispose.return_value = None

    app = create_app(settings=Settings(_env_file=None, env="test"), db_manager=manager)
    app.dependency_overrides[get_auth_db_session] = lambda: fake_db
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    client = TestClient(app)
    client.cookies.set(SESSION_COOKIE_NAME, "tok")
    return client, user, sess


def _make_item(
    *,
    org_id=None,
    title: str = "Threat Report",
    summary: str | None = "Details with cve-2026-1234 and T1059.001",
    processing_status: str = "pending",
    cve_ids: list[str] | None = None,
) -> IntelligenceItem:
    now = datetime.now(UTC)
    return IntelligenceItem(
        id=uuid4(),
        organization_id=org_id,
        source_id=uuid4(),
        source_name_snapshot="CERT Research",
        canonical_url="https://example.org/advisory/1",
        title=title,
        summary=summary,
        raw_categories=["malware"],
        published_at=now - timedelta(hours=2),
        collected_at=now,
        content_hash="a" * 64,
        epistemic_label="source_claim",
        region="global",
        category="threat_research",
        threat_type="malware",
        severity_hint="high",
        cve_ids=cve_ids if cve_ids is not None else [],
        triage_status="new",
        processing_status=processing_status,
        extracted_iocs={"ipv4": [], "domains": [], "urls": [], "hashes": [], "emails": []},
        mitre_techniques=[],
        word_count=0,
    )


def test_normalizer_cleans_unicode_html_control_chars_and_is_deterministic() -> None:
    raw_title = "  Ａｄｖｉｓｏｒｙ\x00\x07: <b>Ransomware</b>   Update  "
    raw_text = (
        "<p>Observed \u200bpayload\x08 dropping "
        "<script>alert(1)</script> dropper.exe and report.pdf.</p>"
    )
    res1 = process_content(raw_title, raw_text)
    res2 = process_content(raw_title, raw_text)

    assert res1.processor_version == PROCESSOR_VERSION
    assert res1.normalized_title == "Advisory : Ransomware Update"
    assert "\x00" not in res1.normalized_title
    assert "<b>" not in res1.normalized_title
    assert "<p>" not in res1.cleaned_text
    assert res1.word_count == len(res1.cleaned_text.split())
    assert len(res1.normalized_fingerprint) == 64
    assert res1.normalized_fingerprint == res2.normalized_fingerprint
    assert "dropper.exe" not in res1.extracted_iocs["domains"]
    assert "report.pdf" not in res1.extracted_iocs["domains"]


def test_normalizer_extracts_defanged_iocs_cves_and_mitre_techniques() -> None:
    md5 = "d41d8cd98f00b204e9800998ecf8427e"
    sha256 = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
    text = (
        "C2 at hxxps[:]//evil[.]example[.]org/stage2 and hxxp://dropper(.)example(.)net/a. "
        "Beacon hit 198[.]51[.]100[.]12 and invalid 999.1.1.1 plus 256.0.0.1. "
        "Contact actor[@]malicious[.]org with hashes "
        f"{md5} and {sha256}. "
        "Exploits cve-2026-4321 and CVE-2026-4321 using t1059.001 and T1566."
    )
    res = process_content("Campaign Alert", text)

    assert res.extracted_iocs["ipv4"] == ["198.51.100.12"]
    assert "https://evil.example.org/stage2" in res.extracted_iocs["urls"]
    assert "http://dropper.example.net/a" in res.extracted_iocs["urls"]
    assert "evil.example.org" in res.extracted_iocs["domains"]
    assert "dropper.example.net" in res.extracted_iocs["domains"]
    assert "actor@malicious.org" in res.extracted_iocs["emails"]
    assert md5 in res.extracted_iocs["hashes"]
    assert sha256.lower() in res.extracted_iocs["hashes"]
    assert res.cve_ids == ["CVE-2026-4321"]
    assert res.mitre_techniques == ["T1059.001", "T1566"]


def test_apply_processing_preserves_original_provenance_and_merges_cves() -> None:
    item = _make_item(
        title="  Raw   <b>Title</b> ",
        summary="Saw 203.0.113.5 exploiting CVE-2026-2222 via T1059.001",
        cve_ids=["CVE-2025-1111"],
    )
    orig_title = item.title
    orig_summary = item.summary
    orig_url = item.canonical_url
    orig_hash = item.content_hash
    orig_pub = item.published_at
    orig_source = item.source_name_snapshot

    apply_processing_to_item(item)

    assert item.title == orig_title
    assert item.summary == orig_summary
    assert item.canonical_url == orig_url
    assert item.content_hash == orig_hash
    assert item.published_at == orig_pub
    assert item.source_name_snapshot == orig_source
    assert item.epistemic_label == "source_claim"
    assert item.processing_status == "processed"
    assert item.processor_version == PROCESSOR_VERSION
    assert item.processed_at is not None
    assert item.cve_ids == ["CVE-2025-1111", "CVE-2026-2222"]
    assert item.mitre_techniques == ["T1059.001"]
    assert item.extracted_iocs["ipv4"] == ["203.0.113.5"]


def test_batch_processing_is_idempotent_and_audits(monkeypatch: pytest.MonkeyPatch) -> None:
    audit_calls: list[dict[str, object]] = []
    monkeypatch.setattr(
        processing_service, "record_audit_event", lambda _db, **kw: audit_calls.append(kw)
    )

    org_id = uuid4()
    actor_id = uuid4()
    item = _make_item(org_id=org_id, processing_status="pending")

    fake_db = MagicMock()
    fake_db.execute.return_value.scalars.return_value.all.return_value = [item]

    run = run_batch_processing(
        fake_db,
        actor_user_id=actor_id,
        actor_org_id=org_id,
        is_admin=False,
        reprocess_all=False,
    )
    assert run.mode == "pending"
    assert run.status == "ok"
    assert run.items_scanned == 1
    assert run.items_processed == 1
    assert run.items_failed == 0
    assert run.organization_id == org_id
    assert item.processing_status == "processed"
    assert len(audit_calls) == 1
    assert audit_calls[0]["action"] == "processing.run_completed"

    # Second run with no pending items scans 0
    fake_db2 = MagicMock()
    fake_db2.execute.return_value.scalars.return_value.all.return_value = []
    run2 = run_batch_processing(
        fake_db2,
        actor_user_id=actor_id,
        actor_org_id=org_id,
        is_admin=False,
        reprocess_all=False,
    )
    assert run2.items_scanned == 0
    assert run2.items_processed == 0


def test_m12_ingest_auto_processes_new_items(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(feeds_service, "record_audit_event", lambda *_a, **_kw: None)
    org_id = uuid4()
    src = IntelligenceSource(
        id=uuid4(),
        organization_id=org_id,
        name="Test RSS Feed",
        url="https://feed.example.org/rss.xml",
        source_type="rss",
        category="threat_research",
        region="global",
        is_enabled=True,
        poll_interval_minutes=60,
        reliability_tier="B_usually_reliable",
        last_status="never_fetched",
        created_by_user_id=uuid4(),
    )
    rss_xml = """<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0"><channel><title>Feed</title>
    <item>
      <title>APT Alert CVE-2026-9001</title>
      <link>https://feed.example.org/item-1</link>
      <description>Observed hxxps://bad[.]example[.]org/x and T1059.001</description>
    </item>
    </channel></rss>"""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "application/rss+xml"}, text=rss_xml)

    fake_db = MagicMock()
    fake_db.execute.return_value.scalars.return_value.all.return_value = []

    run = ingest_source(
        fake_db,
        src,
        actor_user_id=uuid4(),
        actor_org_id=org_id,
        transport=httpx.MockTransport(handler),
        resolver=lambda _host, _port: ["93.184.216.34"],
    )
    assert run.status == "ok"
    assert run.items_created == 1
    added_items = [
        call.args[0]
        for call in fake_db.add.call_args_list
        if isinstance(call.args[0], IntelligenceItem)
    ]
    assert len(added_items) == 1
    stored = added_items[0]
    assert stored.processing_status == "processed"
    assert stored.processor_version == PROCESSOR_VERSION
    assert stored.cve_ids == ["CVE-2026-9001"]
    assert stored.mitre_techniques == ["T1059.001"]
    assert "https://bad.example.org/x" in stored.extracted_iocs["urls"]
    assert stored.epistemic_label == "source_claim"


def test_processing_endpoints_rbac_csrf_and_shared_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(processing_router, "set_tenant_context", lambda *_a, **_kw: None)
    audit_calls: list[dict[str, object]] = []
    monkeypatch.setattr(
        processing_router, "record_audit_event", lambda _db, **kw: audit_calls.append(kw)
    )

    # Viewer cannot trigger /run or /items/{id}
    viewer_client, viewer, viewer_sess = _build_client("viewer")
    viewer_client.app.dependency_overrides[require_csrf] = lambda: (viewer_sess, viewer)  # type: ignore[attr-defined]
    assert (
        viewer_client.post(
            "/api/v1/processing/run",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={"reprocess_all": False},
        ).status_code
        == 403
    )
    assert (
        viewer_client.post(
            f"/api/v1/processing/items/{uuid4()}",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
        ).status_code
        == 403
    )

    # Missing CSRF on /preview and /run is blocked (403)
    analyst_client, analyst, analyst_sess = _build_client("analyst")
    assert (
        analyst_client.post(
            "/api/v1/processing/preview",
            json={"title": "Test", "text": "Hello 198.51.100.2"},
        ).status_code
        == 403
    )
    assert (
        analyst_client.post(
            "/api/v1/processing/run",
            json={"reprocess_all": False},
        ).status_code
        == 403
    )

    # With CSRF, /preview works cleanly without DB writes
    analyst_client.app.dependency_overrides[require_csrf] = lambda: (analyst_sess, analyst)  # type: ignore[attr-defined]
    prev_resp = analyst_client.post(
        "/api/v1/processing/preview",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"title": "Test", "text": "Observed hxxp://c2[.]example[.]net and CVE-2026-5555"},
    )
    assert prev_resp.status_code == 200
    prev_body = prev_resp.json()
    assert prev_body["cve_ids"] == ["CVE-2026-5555"]
    assert "http://c2.example.net" in prev_body["extracted_iocs"]["urls"]

    # Analyst blocked from reprocessing a shared item (organization_id is None)
    shared_item = _make_item(org_id=None)
    fake_db = MagicMock()
    fake_db.execute.return_value.scalar_one_or_none.return_value = shared_item
    analyst_client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]
    assert (
        analyst_client.post(
            f"/api/v1/processing/items/{shared_item.id}",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
        ).status_code
        == 403
    )

    # Analyst can reprocess own-org item and emits audit event
    org_item = _make_item(org_id=analyst.organization_id)
    fake_db2 = MagicMock()
    fake_db2.execute.return_value.scalar_one_or_none.return_value = org_item
    analyst_client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db2  # type: ignore[attr-defined]
    ok_resp = analyst_client.post(
        f"/api/v1/processing/items/{org_item.id}",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert ok_resp.status_code == 200
    assert ok_resp.json()["processing_status"] == "processed"
    assert len(audit_calls) == 1
    assert audit_calls[0]["action"] == "processing.item_processed"
