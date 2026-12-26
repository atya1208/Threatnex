from __future__ import annotations

import asyncio
import importlib
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import MagicMock
from uuid import uuid4

import httpx
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import IOC, IOCEnrichmentRecord, IOCEnrichmentRun, User, UserSession
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    get_auth_db_session,
    get_current_session,
    require_csrf,
)
from app.modules.enrichment.osint_search import run_unified_osint_search
from app.modules.enrichment.shodan_service import lookup_shodan_indicator

enrichment_router = importlib.import_module("app.modules.enrichment.router")


def _build_client(user: User, fake_db: Any) -> TestClient:
    settings = Settings(env="test")
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    sess = UserSession(
        id=uuid4(),
        user_id=user.id,
        organization_id=user.organization_id,
        token_hash="a" * 64,
        csrf_token_hash="b" * 64,
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    app.dependency_overrides[get_auth_db_session] = lambda: fake_db
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    app.dependency_overrides[require_csrf] = lambda: (sess, user)
    client = TestClient(app)
    client.cookies.set(SESSION_COOKIE_NAME, "session-tok")
    client.headers.update({CSRF_HEADER_NAME: "csrf-tok"})
    return client


def test_shodan_host_200_persists_run_and_record_with_org_scope() -> None:
    org_id = uuid4()
    user_id = uuid4()
    ioc_id = uuid4()
    secret = "SUPER_SECRET_SHODAN_KEY_999"

    fake_ioc = MagicMock(spec=IOC)
    fake_ioc.id = ioc_id
    fake_ioc.organization_id = org_id

    added: list[Any] = []
    fake_db = MagicMock()
    fake_db.execute.return_value.scalar_one_or_none.return_value = fake_ioc
    fake_db.add.side_effect = added.append

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "api.shodan.io"
        assert request.url.path == "/shodan/host/93.184.216.34"
        return httpx.Response(
            200,
            json={
                "org": "Example Hosting",
                "ports": [80, 443],
                "hostnames": ["example.com"],
                "vulns": ["CVE-2026-0001"],
                "tags": ["cdn"],
            },
        )

    cfg = Settings(
        env="test",
        shodan_api_key=secret,  # type: ignore[arg-type]
        enrichment_timeout_seconds=5.0,
        enrichment_max_retries=1,
    )
    out = asyncio.run(
        lookup_shodan_indicator(
            indicator="93.184.216.34",
            settings=cfg,
            organization_id=org_id,
            actor_user_id=user_id,
            ioc_id=ioc_id,
            db=fake_db,
            transport=httpx.MockTransport(handler),
        )
    )

    assert out["provider"] == "shodan"
    assert out["status"] == "ok"
    assert out["indicator"] == "93.184.216.34"
    assert out["indicator_type"] == "ipv4"
    assert out["ports"] == [80, 443]
    assert out["hostnames"] == ["example.com"]
    assert out["vulns"] == ["CVE-2026-0001"]
    assert out["tags"] == ["cdn"]
    assert out["record_id"] is not None
    assert out["run_id"] is not None
    assert secret not in str(out)

    assert len(added) == 2
    runs = [obj for obj in added if isinstance(obj, IOCEnrichmentRun)]
    records = [obj for obj in added if isinstance(obj, IOCEnrichmentRecord)]
    assert len(runs) == 1
    assert len(records) == 1
    assert runs[0].organization_id == org_id
    assert runs[0].ioc_id == ioc_id
    assert runs[0].providers_requested == ["shodan"]
    assert runs[0].status == "ok"
    assert runs[0].succeeded_count == 1
    assert runs[0].failed_count == 0
    assert runs[0].finished_at is not None
    assert records[0].organization_id == org_id
    assert records[0].ioc_id == ioc_id
    assert records[0].provider == "shodan"
    assert records[0].status == "ok"
    fake_db.commit.assert_called_once()


def test_shodan_missing_api_key_returns_unconfigured() -> None:
    cfg = Settings(env="test", shodan_api_key=None)
    out = asyncio.run(lookup_shodan_indicator(indicator="93.184.216.34", settings=cfg))
    assert out["status"] == "unconfigured"
    assert out["provider"] == "shodan"
    assert out["record_id"] is None
    assert out["run_id"] is None
    assert out["error_message"] == "Shodan integration is unconfigured."


def test_shodan_redacts_401_429_5xx_and_timeout() -> None:
    secret = "TOP_SECRET_SHODAN_KEY_ABC"
    cfg = Settings(
        env="test",
        shodan_api_key=secret,  # type: ignore[arg-type]
        enrichment_timeout_seconds=1.0,
        enrichment_max_retries=1,
    )

    for code, expected_status in ((401, "error"), (429, "rate_limited"), (503, "error")):
        calls = {"n": 0}

        def handler(
            _req: httpx.Request,
            _code: int = code,
            _calls: dict[str, int] = calls,
        ) -> httpx.Response:
            _calls["n"] += 1
            return httpx.Response(_code, text=f"Upstream failure for key={secret}")

        out = asyncio.run(
            lookup_shodan_indicator(
                indicator="93.184.216.34",
                settings=cfg,
                transport=httpx.MockTransport(handler),
            )
        )
        assert out["status"] == expected_status
        assert out["http_status"] == code
        assert secret not in str(out)
        if code == 503:
            assert calls["n"] == 2

    def timeout_handler(_req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout(f"timeout reaching api.shodan.io?key={secret}")

    out_timeout = asyncio.run(
        lookup_shodan_indicator(
            indicator="93.184.216.34",
            settings=cfg,
            transport=httpx.MockTransport(timeout_handler),
        )
    )
    assert out_timeout["status"] == "timeout"
    assert secret not in str(out_timeout)


def test_shodan_blocks_private_and_loopback_ips() -> None:
    cfg = Settings(env="test", shodan_api_key="SHOULD_NOT_BE_CALLED")  # type: ignore[arg-type]
    called = False

    def fail_if_called(_req: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={})

    for target in ("127.0.0.1", "10.0.0.5", "192.168.1.10", "169.254.169.254", "::1"):
        out = asyncio.run(
            lookup_shodan_indicator(
                indicator=target,
                settings=cfg,
                transport=httpx.MockTransport(fail_if_called),
            )
        )
        assert out["status"] == "blocked_ssrf"
        assert called is False


def test_osint_search_shodan_path_blocks_ssrf_and_redacts_key(monkeypatch: Any) -> None:
    secret = "OSINT_SHODAN_SECRET_XYZ"
    monkeypatch.setenv("SHODAN_API_KEY", secret)
    org_id = uuid4()

    blocked = run_unified_osint_search(
        org_id=org_id,
        indicator="127.0.0.1",
        providers=["shodan"],
        force_refresh=True,
    )
    assert blocked["opsec_blocked"] is True
    assert blocked["results"][0]["status"] == "blocked_opsec"  # type: ignore[index]

    def fail_transport(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text=f"Invalid key {secret}")

    res = run_unified_osint_search(
        org_id=org_id,
        indicator="93.184.216.34",
        providers=["shodan"],
        force_refresh=True,
        transport=httpx.MockTransport(fail_transport),
    )
    assert secret not in str(res)


def test_shodan_endpoint_rbac_and_cross_tenant_404_with_zero_writes(monkeypatch: Any) -> None:
    org_id = uuid4()
    bind_mock = MagicMock()
    monkeypatch.setattr(enrichment_router, "set_tenant_context", bind_mock)

    added: list[Any] = []
    fake_db = MagicMock()
    fake_db.execute.return_value.scalar_one_or_none.return_value = None  # cross-tenant IOC
    fake_db.add.side_effect = added.append

    viewer = User(
        id=uuid4(),
        organization_id=org_id,
        email="viewer@example.local",
        display_name="Viewer",
        role="viewer",
        password_hash="x",
        is_active=True,
    )
    viewer_client = _build_client(viewer, fake_db)
    resp_viewer = viewer_client.post(
        "/api/v1/enrichment/shodan", json={"indicator": "93.184.216.34"}
    )
    assert resp_viewer.status_code == 403

    analyst = User(
        id=uuid4(),
        organization_id=org_id,
        email="analyst@example.local",
        display_name="Analyst",
        role="analyst",
        password_hash="x",
        is_active=True,
    )
    analyst_client = _build_client(analyst, fake_db)

    # Real service path: missing/cross-tenant IOC must raise 404 with ZERO run/record writes
    resp_cross = analyst_client.post(
        "/api/v1/enrichment/shodan",
        json={"indicator": "93.184.216.34", "ioc_id": str(uuid4())},
    )
    assert resp_cross.status_code == 404
    assert added == []
    bind_mock.assert_called_once()
