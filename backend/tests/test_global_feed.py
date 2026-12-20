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
from app.modules.global_feed.classifier import classify_intel_item
from app.modules.global_feed.freshness import compute_source_freshness, is_international_source
from app.modules.security.crypto import hash_token_sha256

global_router = importlib.import_module("app.modules.global_feed.router")
feeds_service = importlib.import_module("app.modules.feeds.service")

PUBLIC_RESOLVER = lambda _h, _p: ("93.184.216.34",)  # noqa: E731


def test_deterministic_classifier_covers_threat_types_and_cves() -> None:
    rw = classify_intel_item(
        title="LockBit ransomware campaign targets healthcare",
        summary="Double extortion attack with CVSS 9.1.",
    )
    assert rw.threat_type == "ransomware"
    assert rw.severity_hint == "critical"

    apt = classify_intel_item(
        title="APT29 espionage operation observed",
        summary="State-sponsored phishing lures.",
    )
    assert apt.threat_type == "apt"

    vuln = classify_intel_item(
        title="Zero-day RCE in edge router (cve-2026-4444)",
        summary="Actively exploited CVE-2026-4444 and CVE-2026-1111.",
    )
    assert vuln.threat_type == "vulnerability"
    assert vuln.severity_hint == "critical"
    assert vuln.cve_ids == ["CVE-2026-1111", "CVE-2026-4444"]

    phish = classify_intel_item(
        title="New spear-phishing credential harvesting kit",
        summary="Moderate risk reported.",
    )
    assert phish.threat_type == "phishing"
    assert phish.severity_hint == "medium"

    neutral = classify_intel_item(title="Quarterly briefing notes", summary=None)
    assert neutral.threat_type == "general"
    assert neutral.severity_hint == "unknown"
    assert neutral.cve_ids == []


def test_source_freshness_and_international_filter() -> None:
    now = datetime.now(UTC)

    def _src(**overrides: object) -> IntelligenceSource:
        base = {
            "id": uuid4(),
            "organization_id": None,
            "name": "Feed",
            "url": "https://example.org/rss",
            "source_type": "rss",
            "category": "news",
            "region": "global",
            "is_enabled": True,
            "poll_interval_minutes": 60,
            "reliability_tier": "B_usually_reliable",
            "last_status": "never_fetched",
            "last_fetched_at": None,
        }
        base.update(overrides)
        return IntelligenceSource(**base)

    assert compute_source_freshness(_src(), now=now) == "never_fetched"
    assert compute_source_freshness(_src(last_status="rate_limited"), now=now) == "rate_limited"
    assert compute_source_freshness(_src(last_status="error"), now=now) == "failing"
    assert (
        compute_source_freshness(
            _src(last_status="ok", last_fetched_at=now - timedelta(minutes=30)),
            now=now,
        )
        == "healthy"
    )
    assert (
        compute_source_freshness(
            _src(last_status="ok", last_fetched_at=now - timedelta(minutes=121)),
            now=now,
        )
        == "stale"
    )
    assert is_international_source(_src(region="india", category="cert_advisory")) is False
    assert is_international_source(_src(region="global", category="cert_advisory")) is True
    assert is_international_source(_src(region="global", category="news")) is True


def test_m12_ingestion_hooks_classifier_automatically(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(feeds_service, "record_audit_event", lambda *_a, **_kw: None)
    org_id = uuid4()
    src = IntelligenceSource(
        id=uuid4(),
        organization_id=org_id,
        name="BleepingComputer",
        url="https://www.bleepingcomputer.com/feed/",
        source_type="rss",
        category="news",
        region="global",
        is_enabled=True,
        poll_interval_minutes=60,
        reliability_tier="B_usually_reliable",
        last_status="never_fetched",
    )
    rss = b"""<?xml version="1.0"?>
    <rss version="2.0"><channel><item>
      <title>Zero-day ransomware exploits CVE-2026-8888</title>
      <link>https://www.bleepingcomputer.com/news/1</link>
      <description>Critical actively exploited vulnerability.</description>
    </item></channel></rss>"""

    added: list[object] = []
    fake_db = MagicMock()
    fake_db.add.side_effect = lambda obj: added.append(obj)
    fake_db.execute.return_value.scalars.return_value.all.return_value = []

    run = ingest_source(
        fake_db,
        src,
        actor_user_id=uuid4(),
        actor_org_id=org_id,
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, content=rss)),
        resolver=PUBLIC_RESOLVER,
    )
    assert run.status == "ok"
    items = [o for o in added if isinstance(o, IntelligenceItem)]
    assert len(items) == 1
    assert items[0].region == "global"
    assert items[0].category == "news"
    assert items[0].threat_type == "ransomware"
    assert items[0].severity_hint == "critical"
    assert items[0].cve_ids == ["CVE-2026-8888"]
    assert items[0].epistemic_label == "source_claim"
    assert items[0].published_at is None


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


def test_global_feed_triage_rbac_csrf_and_audit(monkeypatch: pytest.MonkeyPatch) -> None:
    viewer_client, _, _ = _build_client("viewer")
    assert viewer_client.post("/api/v1/global-feed/classify").status_code == 403
    assert viewer_client.post("/api/v1/global-feed/fetch").status_code == 403
    assert (
        viewer_client.patch(
            f"/api/v1/global-feed/items/{uuid4()}/triage",
            json={"triage_status": "reviewed"},
        ).status_code
        == 403
    )

    analyst_client, analyst, sess = _build_client("analyst")
    # Missing CSRF -> 403
    assert (
        analyst_client.patch(
            f"/api/v1/global-feed/items/{uuid4()}/triage",
            json={"triage_status": "reviewed"},
        ).status_code
        == 403
    )

    analyst_client.app.dependency_overrides[require_csrf] = lambda: (sess, analyst)  # type: ignore[attr-defined]
    monkeypatch.setattr(global_router, "set_tenant_context", lambda *_a, **_kw: None)
    audits: list[dict[str, object]] = []
    monkeypatch.setattr(
        global_router,
        "record_audit_event",
        lambda _db, **kwargs: audits.append(kwargs),
    )

    now = datetime.now(UTC)
    item = IntelligenceItem(
        id=uuid4(),
        organization_id=analyst.organization_id,
        source_id=uuid4(),
        source_name_snapshot="The Hacker News",
        canonical_url="https://thehackernews.com/1",
        title="Supply chain attack",
        summary="Malicious package reported.",
        raw_categories=[],
        region="global",
        category="news",
        threat_type="supply_chain",
        severity_hint="high",
        cve_ids=[],
        triage_status="new",
        published_at=None,
        collected_at=now,
        content_hash="b" * 64,
        epistemic_label="source_claim",
    )
    fake_db = MagicMock()
    fake_db.execute.return_value.one_or_none.return_value = (item, "B_usually_reliable")
    analyst_client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]

    resp = analyst_client.patch(
        f"/api/v1/global-feed/items/{item.id}/triage",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"triage_status": "reviewed"},
    )
    assert resp.status_code == 200
    assert resp.json()["triage_status"] == "reviewed"
    assert audits[-1]["action"] == "global_feed.item_triaged"

    # Analyst cannot triage shared item
    shared_item = IntelligenceItem(
        id=uuid4(),
        organization_id=None,
        source_id=uuid4(),
        source_name_snapshot="CISA",
        canonical_url="https://cisa.gov/1",
        title="Shared alert",
        summary=None,
        raw_categories=[],
        region="global",
        category="vulnerability",
        threat_type="vulnerability",
        severity_hint="high",
        cve_ids=[],
        triage_status="new",
        published_at=None,
        collected_at=now,
        content_hash="c" * 64,
        epistemic_label="source_claim",
    )
    fake_db.execute.return_value.one_or_none.return_value = (shared_item, "A_completely_reliable")
    blocked = analyst_client.patch(
        f"/api/v1/global-feed/items/{shared_item.id}/triage",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"triage_status": "archived"},
    )
    assert blocked.status_code == 403
