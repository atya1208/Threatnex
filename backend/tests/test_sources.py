from __future__ import annotations

import importlib
from datetime import UTC, datetime
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import IntelligenceSource, User, UserSession
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    get_auth_db_session,
    get_current_session,
    require_csrf,
)
from app.modules.security.crypto import hash_token_sha256
from app.modules.sources.presets import PUBLIC_SOURCE_PRESETS

sources_router = importlib.import_module("app.modules.sources.router")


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
        expires_at=datetime.now(UTC),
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


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127.0.0.1/feed.xml",
        "http://169.254.169.254/latest/meta-data/",
        "file:///etc/passwd",
        "http://localhost/rss",
        "http://internal.service.local/api",
        "https://user:pass@example.org/feed",
    ],
)
def test_sources_rejects_ssrf_urls_without_network_call(
    bad_url: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, user, sess = _build_client("analyst")
    client.app.dependency_overrides[require_csrf] = lambda: (sess, user)  # type: ignore[attr-defined]
    monkeypatch.setattr(sources_router, "set_tenant_context", lambda *_a, **_kw: None)

    resp = client.post(
        "/api/v1/sources",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={
            "name": "Bad Source",
            "url": bad_url,
            "source_type": "rss",
            "category": "news",
        },
    )
    assert resp.status_code == 422


def test_sources_viewer_read_only_csrf_and_shared_admin_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    viewer_client, _, _ = _build_client("viewer")
    assert (
        viewer_client.post(
            "/api/v1/sources",
            json={
                "name": "Feed",
                "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
                "source_type": "rss",
                "category": "cert_advisory",
            },
        ).status_code
        == 403
    )

    analyst_client, analyst, sess = _build_client("analyst")
    # Missing CSRF -> 403
    assert (
        analyst_client.post(
            "/api/v1/sources",
            json={
                "name": "Feed",
                "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
                "source_type": "rss",
                "category": "cert_advisory",
            },
        ).status_code
        == 403
    )

    # Analyst cannot create shared source
    analyst_client.app.dependency_overrides[require_csrf] = lambda: (sess, analyst)  # type: ignore[attr-defined]
    monkeypatch.setattr(sources_router, "set_tenant_context", lambda *_a, **_kw: None)
    shared_attempt = analyst_client.post(
        "/api/v1/sources",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={
            "name": "Global Feed",
            "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
            "source_type": "rss",
            "category": "cert_advisory",
            "scope": "shared",
        },
    )
    assert shared_attempt.status_code == 403

    # Analyst cannot seed global public presets
    assert (
        analyst_client.post(
            "/api/v1/sources/presets/seed",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
        ).status_code
        == 403
    )


def test_sources_create_toggle_delete_and_audit_events(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, user, sess = _build_client("admin")
    client.app.dependency_overrides[require_csrf] = lambda: (sess, user)  # type: ignore[attr-defined]
    monkeypatch.setattr(sources_router, "set_tenant_context", lambda *_a, **_kw: None)

    audits: list[dict[str, object]] = []
    monkeypatch.setattr(
        sources_router,
        "record_audit_event",
        lambda _db, **kwargs: audits.append(kwargs),
    )

    # Reject invalid poll interval and extra field
    assert (
        client.post(
            "/api/v1/sources",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={
                "name": "Too fast",
                "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
                "source_type": "rss",
                "category": "cert_advisory",
                "poll_interval_minutes": 5,
            },
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/sources",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={
                "name": "Extra",
                "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
                "source_type": "rss",
                "category": "cert_advisory",
                "organization_id": str(uuid4()),
            },
        ).status_code
        == 422
    )

    now = datetime.now(UTC)

    def _populate(obj: object) -> None:
        if isinstance(obj, IntelligenceSource):
            obj.id = obj.id or uuid4()
            obj.created_at = now
            obj.updated_at = now

    fake_db = MagicMock()
    fake_db.refresh.side_effect = _populate
    client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]

    created = client.post(
        "/api/v1/sources",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={
            "name": "CERT-In Advisories",
            "url": "https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES01",
            "source_type": "advisory_feed",
            "category": "cert_advisory",
            "region": "India",
            "reliability_tier": "A_completely_reliable",
            "scope": "shared",
        },
    )
    assert created.status_code == 201
    assert created.json()["last_status"] == "never_fetched"
    assert created.json()["scope"] == "shared"
    assert created.json()["region"] == "india"
    assert audits[-1]["action"] == "source.created"

    src_obj = IntelligenceSource(
        id=uuid4(),
        organization_id=None,
        name="CERT-In Advisories",
        url="https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES01",
        source_type="advisory_feed",
        category="cert_advisory",
        region="india",
        is_enabled=True,
        poll_interval_minutes=180,
        reliability_tier="A_completely_reliable",
        last_status="never_fetched",
        created_by_user_id=user.id,
        created_at=now,
        updated_at=now,
    )
    fake_db.execute.return_value.scalar_one_or_none.return_value = src_obj

    toggled = client.patch(
        f"/api/v1/sources/{src_obj.id}",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"is_enabled": False},
    )
    assert toggled.status_code == 200
    assert toggled.json()["is_enabled"] is False
    assert audits[-1]["action"] == "source.toggled"

    updated = client.patch(
        f"/api/v1/sources/{src_obj.id}",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"poll_interval_minutes": 240},
    )
    assert updated.status_code == 200
    assert audits[-1]["action"] == "source.updated"

    deleted = client.delete(
        f"/api/v1/sources/{src_obj.id}",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert deleted.status_code == 204
    assert audits[-1]["action"] == "source.deleted"


def test_sources_preset_catalog_seed_is_idempotent(monkeypatch: pytest.MonkeyPatch) -> None:
    client, user, sess = _build_client("admin")
    client.app.dependency_overrides[require_csrf] = lambda: (sess, user)  # type: ignore[attr-defined]
    monkeypatch.setattr(sources_router, "set_tenant_context", lambda *_a, **_kw: None)
    monkeypatch.setattr(sources_router, "record_audit_event", lambda *_a, **_kw: None)

    fake_db = MagicMock()
    # First 2 already exist, remaining created
    fake_db.execute.return_value.scalar_one_or_none.side_effect = [
        uuid4(),
        uuid4(),
        *[None] * (len(PUBLIC_SOURCE_PRESETS) - 2),
    ]
    client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]

    resp = client.post(
        "/api/v1/sources/presets/seed",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
    )
    assert resp.status_code == 200
    assert resp.json() == {
        "created": len(PUBLIC_SOURCE_PRESETS) - 2,
        "skipped_existing": 2,
        "total_presets": len(PUBLIC_SOURCE_PRESETS),
    }
