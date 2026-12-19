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
from app.db.models import FeedFetchRun, IntelligenceItem, IntelligenceSource, User, UserSession
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    get_auth_db_session,
    get_current_session,
    require_csrf,
)
from app.modules.feeds.fetcher import FeedFetchError, fetch_feed_safely
from app.modules.feeds.parsers import FeedParseError, parse_feed_payload
from app.modules.feeds.service import ingest_source
from app.modules.security.crypto import hash_token_sha256

feeds_router = importlib.import_module("app.modules.feeds.router")
feeds_service = importlib.import_module("app.modules.feeds.service")

PUBLIC_RESOLVER = lambda _h, _p: ("93.184.216.34",)  # noqa: E731

RSS_SAMPLE = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>Sample CTI Feed</title>
    <item>
      <title>Zero-day Advisory</title>
      <link>https://example.org/advisory/1</link>
      <guid>adv-1</guid>
      <description><![CDATA[<p>Details <script>alert(1)</script><b>here</b>.</p>]]></description>
      <category>ransomware</category>
      <pubDate>Thu, 18 Dec 2026 10:00:00 GMT</pubDate>
    </item>
  </channel>
</rss>"""

ATOM_SAMPLE = b"""<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Sample Atom</title>
  <entry>
    <id>tag:example.org,2026:2</id>
    <title>Malware Campaign</title>
    <link rel="alternate" href="https://example.org/atom/2" />
    <summary>Plain summary text.</summary>
    <category term="apt" />
  </entry>
</feed>"""

CISA_KEV_SAMPLE = b"""{
  "title": "CISA Catalog of Known Exploited Vulnerabilities",
  "vulnerabilities": [
    {
      "cveID": "CVE-2026-9999",
      "vendorProject": "Acme",
      "product": "Gateway",
      "vulnerabilityName": "Acme Gateway RCE",
      "dateAdded": "2026-12-17",
      "shortDescription": "Remote code execution via crafted header."
    }
  ]
}"""


def test_parse_rss_atom_cisa_kev_and_reject_xxe() -> None:
    rss_items = parse_feed_payload(
        RSS_SAMPLE,
        source_url="https://example.org/rss.xml",
        source_type="rss",
    )
    assert len(rss_items) == 1
    assert rss_items[0].title == "Zero-day Advisory"
    assert rss_items[0].summary == "Details here ."
    assert "script" not in (rss_items[0].summary or "")
    assert len(rss_items[0].content_hash) == 64
    assert rss_items[0].published_at is not None

    atom_items = parse_feed_payload(
        ATOM_SAMPLE,
        source_url="https://example.org/atom.xml",
        source_type="atom",
    )
    assert len(atom_items) == 1
    assert atom_items[0].canonical_url == "https://example.org/atom/2"
    # Absent published_at MUST remain None (never fabricated)
    assert atom_items[0].published_at is None

    kev_items = parse_feed_payload(
        CISA_KEV_SAMPLE,
        source_url="https://www.cisa.gov/kev.json",
        source_type="json_api",
    )
    assert len(kev_items) == 1
    assert kev_items[0].external_id == "CVE-2026-9999"
    assert kev_items[0].canonical_url == "https://nvd.nist.gov/vuln/detail/CVE-2026-9999"

    xxe = b"""<?xml version="1.0"?>
    <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
    <rss><channel><item><title>&xxe;</title></item></channel></rss>"""
    with pytest.raises(FeedParseError, match="DOCTYPE"):
        parse_feed_payload(xxe, source_url="https://example.org/bad.xml", source_type="rss")


def test_fetcher_ssrf_redirect_rate_limit_timeout_and_size_cap() -> None:
    # Redirect to cloud metadata IP must be blocked
    def _redirect_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

    with pytest.raises(FeedFetchError) as exc_ssrf:
        fetch_feed_safely(
            "https://example.org/start.xml",
            transport=httpx.MockTransport(_redirect_handler),
            resolver=PUBLIC_RESOLVER,
        )
    assert exc_ssrf.value.status_kind == "ssrf_blocked"

    # HTTP 429 mapped explicitly to rate_limited
    def _rate_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(429)

    with pytest.raises(FeedFetchError) as exc_429:
        fetch_feed_safely(
            "https://example.org/rl.xml",
            transport=httpx.MockTransport(_rate_handler),
            resolver=PUBLIC_RESOLVER,
        )
    assert exc_429.value.status_kind == "rate_limited"
    assert exc_429.value.http_status == 429

    # Timeout handled cleanly
    def _timeout_handler(_req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out")

    with pytest.raises(FeedFetchError) as exc_to:
        fetch_feed_safely(
            "https://example.org/slow.xml",
            transport=httpx.MockTransport(_timeout_handler),
            resolver=PUBLIC_RESOLVER,
        )
    assert exc_to.value.status_kind == "error"

    # Size cap enforced
    def _big_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"A" * 2048)

    with pytest.raises(FeedFetchError, match="byte limit"):
        fetch_feed_safely(
            "https://example.org/huge.xml",
            transport=httpx.MockTransport(_big_handler),
            resolver=PUBLIC_RESOLVER,
            max_bytes=512,
        )


def test_ingest_source_idempotency_and_provenance(monkeypatch: pytest.MonkeyPatch) -> None:
    audits: list[dict[str, object]] = []
    monkeypatch.setattr(
        feeds_service,
        "record_audit_event",
        lambda _db, **kwargs: audits.append(kwargs),
    )

    org_id = uuid4()
    actor_id = uuid4()
    src = IntelligenceSource(
        id=uuid4(),
        organization_id=org_id,
        name="Example CTI",
        url="https://example.org/feed.xml",
        source_type="rss",
        category="news",
        region="global",
        is_enabled=True,
        poll_interval_minutes=60,
        reliability_tier="B_usually_reliable",
        last_status="never_fetched",
    )

    added: list[object] = []
    fake_db = MagicMock()
    fake_db.add.side_effect = lambda obj: added.append(obj)
    # First run: zero existing URLs
    fake_db.execute.return_value.scalars.return_value.all.return_value = []

    transport = httpx.MockTransport(lambda _r: httpx.Response(200, content=RSS_SAMPLE))
    run1 = ingest_source(
        fake_db,
        src,
        actor_user_id=actor_id,
        actor_org_id=org_id,
        transport=transport,
        resolver=PUBLIC_RESOLVER,
    )
    assert run1.status == "ok"
    assert run1.items_fetched == 1
    assert run1.items_created == 1
    assert run1.items_skipped == 0
    assert src.last_status == "ok"
    assert audits[-1]["action"] == "feed.fetch_completed"

    created_items = [o for o in added if isinstance(o, IntelligenceItem)]
    assert len(created_items) == 1
    assert created_items[0].source_name_snapshot == "Example CTI"
    assert created_items[0].epistemic_label == "source_claim"

    # Second run: same canonical_url already exists -> skipped idempotently
    fake_db.execute.return_value.scalars.return_value.all.return_value = [
        "https://example.org/advisory/1"
    ]
    run2 = ingest_source(
        fake_db,
        src,
        actor_user_id=actor_id,
        actor_org_id=org_id,
        transport=transport,
        resolver=PUBLIC_RESOLVER,
    )
    assert run2.items_created == 0
    assert run2.items_skipped == 1
    assert isinstance(run2, FeedFetchRun)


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


def test_feed_endpoints_rbac_and_csrf(monkeypatch: pytest.MonkeyPatch) -> None:
    viewer_client, _, _ = _build_client("viewer")
    assert viewer_client.post(f"/api/v1/feeds/sources/{uuid4()}/fetch").status_code == 403
    assert viewer_client.post("/api/v1/feeds/fetch-enabled").status_code == 403

    analyst_client, analyst, sess = _build_client("analyst")
    # Missing CSRF rejected
    assert analyst_client.post(f"/api/v1/feeds/sources/{uuid4()}/fetch").status_code == 403
    assert analyst_client.post("/api/v1/feeds/fetch-enabled").status_code == 403

    # Analyst cannot trigger fetch on a shared source
    analyst_client.app.dependency_overrides[require_csrf] = lambda: (sess, analyst)  # type: ignore[attr-defined]
    monkeypatch.setattr(feeds_router, "set_tenant_context", lambda *_a, **_kw: None)
    shared_src = IntelligenceSource(
        id=uuid4(),
        organization_id=None,
        name="Shared CISA",
        url="https://www.cisa.gov/cybersecurity-advisories/all.xml",
        source_type="rss",
        category="cert_advisory",
        region="global",
        is_enabled=True,
        poll_interval_minutes=120,
        reliability_tier="A_completely_reliable",
        last_status="never_fetched",
    )
    fake_db = MagicMock()
    fake_db.execute.return_value.scalar_one_or_none.return_value = shared_src
    analyst_client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]

    resp = analyst_client.post(
        f"/api/v1/feeds/sources/{shared_src.id}/fetch",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert resp.status_code == 403
