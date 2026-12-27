from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import IOC, Campaign, User, UserSession, Vulnerability
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    get_auth_db_session,
    get_current_session,
)
from app.modules.enrichment.osint_zero_key import (
    lookup_greynoise_community,
    lookup_malwarebazaar,
    lookup_shodan_internetdb,
    lookup_threatfox,
    lookup_wayback_cdx,
)
from app.modules.feeds.auto_scheduler import classify_source_health
from app.modules.security.crypto import hash_token_sha256
from app.modules.sources.presets import RELIABLE_ZERO_KEY_FEEDS
from app.modules.wazuh import router as wazuh_mod


def _make_client(*, role: str = "analyst", db: Any = None) -> tuple[TestClient, Any]:
    oid, uid = uuid4(), uuid4()
    user = User(
        id=uid,
        organization_id=oid,
        email=f"{role}@threatnex.local",
        display_name=role.title(),
        password_hash="x",
        role=role,
        is_active=True,
    )
    sess = UserSession(
        id=uuid4(),
        user_id=uid,
        organization_id=oid,
        token_hash=hash_token_sha256("tok"),
        csrf_token_hash=hash_token_sha256("csrf-v24"),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    settings = Settings(_env_file=None, env="test", database_url="")
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    if db is not None:
        app.dependency_overrides[get_auth_db_session] = lambda: db
    return TestClient(app), oid


def test_reliable_zero_key_feeds_and_health_classification() -> None:
    names = {f["name"] for f in RELIABLE_ZERO_KEY_FEEDS}
    assert "CERT-In Advisories" in names
    assert "CISA KEV Catalog (JSON)" in names
    assert "NVD CVE 2.0 (NIST)" in names
    assert "FIRST EPSS" in names
    assert "abuse.ch ThreatFox" in names
    assert "abuse.ch URLhaus" in names
    assert "abuse.ch MalwareBazaar" in names
    assert "abuse.ch Feodo Tracker" in names
    assert "OpenPhish Feed" in names

    now = datetime.now(UTC)
    assert (
        classify_source_health(
            SimpleNamespace(last_status="ok", last_fetched_at=now, last_error=None), now=now
        )
        == "Live"
    )
    assert (
        classify_source_health(
            SimpleNamespace(
                last_status="ok",
                last_fetched_at=now - timedelta(days=5),
                poll_interval_minutes=60,
                last_error=None,
            ),
            now=now,
        )
        == "Stale"
    )
    assert (
        classify_source_health(
            SimpleNamespace(
                last_status="error", last_fetched_at=now, last_error="Cloudflare 403 Forbidden"
            ),
            now=now,
        )
        == "Blocked"
    )
    assert (
        classify_source_health(
            SimpleNamespace(last_status="never_fetched", last_fetched_at=None, last_error=None),
            now=now,
        )
        == "Never fetched"
    )


def test_scheduler_status_and_config_intervals() -> None:
    client, _ = _make_client(role="analyst")
    hdrs = {CSRF_HEADER_NAME: "csrf-v24"}
    assert client.get("/api/v1/feeds/scheduler/status").status_code == 200
    r_ok = client.patch("/api/v1/feeds/scheduler/config", json={"interval_hours": 6}, headers=hdrs)
    assert r_ok.status_code == 200
    assert r_ok.json()["interval_hours"] == 6
    assert (
        client.patch(
            "/api/v1/feeds/scheduler/config", json={"interval_hours": 99}, headers=hdrs
        ).status_code
        == 422
    )


def test_zero_key_osint_adapters_and_opsec_guards() -> None:
    # OPSEC blocks RFC1918 / loopback
    assert lookup_shodan_internetdb("10.0.0.5")["status"] == "blocked_opsec"
    assert lookup_greynoise_community("127.0.0.1")["status"] == "blocked_opsec"

    # Mocked Shodan InternetDB
    shodan_t = httpx.MockTransport(
        lambda _r: httpx.Response(
            200,
            json={
                "ports": [22, 443],
                "hostnames": ["gw.example"],
                "vulns": ["CVE-2026-0001"],
                "tags": ["vpn"],
            },
        )
    )
    sh = lookup_shodan_internetdb("93.184.216.34", transport=shodan_t)
    assert sh["status"] == "ok" and sh["data"]["ports"] == [22, 443]

    # Mocked GreyNoise Community
    gn_t = httpx.MockTransport(
        lambda _r: httpx.Response(
            200,
            json={"noise": True, "riot": False, "classification": "malicious", "name": "scanner"},
        )
    )
    gn = lookup_greynoise_community("93.184.216.34", transport=gn_t)
    assert gn["status"] == "ok" and gn["data"]["noise"] is True

    # Mocked ThreatFox & MalwareBazaar
    tf_t = httpx.MockTransport(
        lambda _r: httpx.Response(200, json={"data": [{"ioc": "93.184.216.34"}]})
    )
    assert lookup_threatfox("93.184.216.34", transport=tf_t)["status"] == "ok"
    mb_t = httpx.MockTransport(
        lambda _r: httpx.Response(200, json={"data": [{"sha256_hash": "a" * 64}]})
    )
    assert lookup_malwarebazaar("a" * 64, transport=mb_t)["status"] == "ok"

    # Mocked Wayback CDX
    wb_t = httpx.MockTransport(
        lambda _r: httpx.Response(
            200, json=[["ts", "url", "code"], ["20260101", "http://example.com", "200"]]
        )
    )
    assert lookup_wayback_cdx("example.com", transport=wb_t)["data"]["snapshots_found"] == 1

    # Route-level TLP:RED & RFC1918 403 OPSEC blocks
    client, _ = _make_client(role="analyst")
    assert (
        client.post(
            "/api/v1/enrichment/zero-key-osint/lookup",
            json={"indicator": "93.184.216.34", "tlp": "tlp_red"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/enrichment/zero-key-osint/lookup",
            json={"indicator": "192.168.1.1", "tlp": "tlp_green"},
        ).status_code
        == 403
    )


def test_wazuh_not_configured_and_auto_correlation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WAZUH_MANAGER_URL", raising=False)
    monkeypatch.delenv("WAZUH_INDEXER_URL", raising=False)
    monkeypatch.setattr(wazuh_mod, "set_tenant_context", lambda *_a, **_kw: None)

    class _ScalarRes:
        def __init__(self, rows: list[Any]) -> None:
            self._rows = rows

        def all(self) -> list[Any]:
            return list(self._rows)

    class _ExecRes:
        def __init__(self, rows: list[Any]) -> None:
            self._rows = rows

        def scalars(self) -> _ScalarRes:
            return _ScalarRes(self._rows)

    class _CorrDB:
        def execute(self, stmt: Any) -> _ExecRes:
            descs = getattr(stmt, "column_descriptions", [])
            entity = descs[0].get("entity") if descs else None
            if entity is Vulnerability:
                return _ExecRes([Vulnerability(id=uuid4(), cve_id="CVE-2026-1234", is_kev=True)])
            if entity is IOC:
                return _ExecRes(
                    [
                        IOC(
                            id=uuid4(),
                            normalized_value="93.184.216.34",
                            defanged_value="93[.]184[.]216[.]34",
                            severity="high",
                        )
                    ]
                )
            if entity is Campaign:
                return _ExecRes(
                    [Campaign(id=uuid4(), name="TestCamp", description="Uses 93.184.216.34")]
                )
            return _ExecRes([])

    client, _ = _make_client(role="analyst", db=_CorrDB())
    st = client.get("/api/v1/wazuh/status")
    assert st.status_code == 200
    assert st.json()["configured"] is False
    assert st.json()["badge"] == "Not Configured"

    corr = client.post(
        "/api/v1/wazuh/correlate",
        json={"cves": ["CVE-2026-1234"], "indicators": ["93[.]184[.]216[.]34"]},
    )
    assert corr.status_code == 200
    body = corr.json()
    assert body["total_matches"] == 3
    assert all("#/hunting-room?seed_type=" in m["hunt_route"] for m in body["matches"])
