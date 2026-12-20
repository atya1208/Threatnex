from __future__ import annotations

import importlib
import json
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseHealthResult, DatabaseManager
from app.db.models import IOC, IOCEnrichmentRecord, IOCEnrichmentRun, User, UserSession
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    get_auth_db_session,
    get_current_session,
    require_csrf,
)
from app.modules.enrichment.providers import run_provider_for_ioc
from app.modules.enrichment.service import enrich_org_ioc
from app.modules.security.crypto import hash_token_sha256

enrichment_router = importlib.import_module("app.modules.enrichment.router")
enrichment_service = importlib.import_module("app.modules.enrichment.service")


def _public_resolver(_host: str, _port: int) -> list[str]:
    return ["93.184.216.34"]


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
    manager.check_connection.return_value = DatabaseHealthResult(
        configured=True,
        status="connected",
        latency_ms=5.0,
        detail="Connected",
    )
    manager.initialize.return_value = None
    manager.dispose.return_value = None

    app = create_app(settings=Settings(_env_file=None, env="test"), db_manager=manager)
    app.dependency_overrides[get_auth_db_session] = lambda: fake_db
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    client = TestClient(app)
    client.cookies.set(SESSION_COOKIE_NAME, "tok")
    return client, user, sess


def test_public_ipv4_ptr_rdap_and_cymru_asn_mock_transport() -> None:
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        url = str(request.url)
        if "in-addr.arpa" in url and "type=PTR" in url:
            return httpx.Response(
                200,
                json={"Answer": [{"data": "edge.example.net."}]},
            )
        if "rdap.org/ip/" in url:
            return httpx.Response(
                200,
                json={
                    "handle": "NET-93-184-216-0-1",
                    "country": "US",
                    "status": ["active"],
                    "cidr0_cidrs": [{"v4prefix": "93.184.216.0", "length": 24}],
                    "entities": [
                        {
                            "roles": ["registrant"],
                            "vcardArray": ["vcard", [["fn", {}, "text", "Example Org Inc."]]],
                        }
                    ],
                    "events": [
                        {"eventAction": "registration", "eventDate": "2010-01-01T00:00:00Z"}
                    ],
                },
            )
        if "origin.asn.cymru.com" in url:
            return httpx.Response(
                200,
                json={"Answer": [{"data": '"15133 | 93.184.216.0/24 | US | arin | 2007-03-19"'}]},
            )
        if "AS15133.asn.cymru.com" in url:
            return httpx.Response(
                200,
                json={"Answer": [{"data": '"15133 | US | arin | 2007-03-19 | EDGECAST, US"'}]},
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    ptr = run_provider_for_ioc(
        "reverse_dns",
        ioc_type="ipv4",
        normalized_value="93.184.216.34",
        transport=transport,
        resolver=_public_resolver,
    )
    assert ptr.status == "ok"
    assert ptr.normalized_data["hostnames"] == ["edge.example.net"]

    rdap = run_provider_for_ioc(
        "rdap",
        ioc_type="ipv4",
        normalized_value="93.184.216.34",
        transport=transport,
        resolver=_public_resolver,
    )
    assert rdap.status == "ok"
    assert rdap.normalized_data["org_or_registrar"] == "Example Org Inc."
    assert rdap.normalized_data["country"] == "US"
    assert rdap.normalized_data["cidr"] == ["93.184.216.0/24"]

    asn = run_provider_for_ioc(
        "asn_geo_cymru",
        ioc_type="ipv4",
        normalized_value="93.184.216.34",
        transport=transport,
        resolver=_public_resolver,
    )
    assert asn.status == "ok"
    assert asn.normalized_data["asn"] == "AS15133"
    assert asn.normalized_data["as_name"] == "EDGECAST, US"
    assert asn.normalized_data["country_code"] == "US"
    assert "no city-level GeoIP" in (asn.limitations or "")
    assert len(seen_urls) == 4


def test_domain_url_and_email_extraction_with_dns_rdap_and_crtsh() -> None:
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        seen_urls.append(url)
        if "dns.google/resolve" in url:
            if "type=A" in url and "type=AAAA" not in url:
                return httpx.Response(200, json={"Answer": [{"data": "93.184.216.34"}]})
            if "type=MX" in url:
                return httpx.Response(200, json={"Answer": [{"data": "10 mail.evil.example."}]})
            return httpx.Response(200, json={"Status": 0})
        if "rdap.org/domain/" in url:
            return httpx.Response(
                200,
                json={"ldhName": "evil.example", "handle": "DOM-1", "status": ["active"]},
            )
        if "crt.sh/" in url:
            return httpx.Response(
                200,
                content=json.dumps(
                    [
                        {
                            "issuer_name": "C=US, O=Let's Encrypt, CN=R10",
                            "common_name": "evil.example",
                            "name_value": "evil.example\nwww.evil.example",
                            "not_before": "2026-01-01T00:00:00",
                            "not_after": "2026-04-01T00:00:00",
                        },
                        {
                            "issuer_name": "C=US, O=Let's Encrypt, CN=R10",
                            "common_name": "evil.example",
                            "name_value": "evil.example",
                            "not_before": "2026-02-01T00:00:00",
                            "not_after": "2026-05-01T00:00:00",
                        },
                    ]
                ),
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    dns_res = run_provider_for_ioc(
        "dns_doh",
        ioc_type="url",
        normalized_value="https://evil.example/dropper.bin",
        transport=transport,
        resolver=_public_resolver,
    )
    assert dns_res.status == "ok"
    assert dns_res.lookup_target == "evil.example"
    assert "Domain-only lookup extracted from URL" in (dns_res.limitations or "")

    email_rdap = run_provider_for_ioc(
        "rdap",
        ioc_type="email",
        normalized_value="phish@evil.example",
        transport=transport,
        resolver=_public_resolver,
    )
    assert email_rdap.status == "ok"
    assert email_rdap.lookup_target == "evil.example"
    assert "Domain-only lookup extracted from email" in (email_rdap.limitations or "")

    ct_res = run_provider_for_ioc(
        "tls_ct_crtsh",
        ioc_type="domain",
        normalized_value="evil.example",
        transport=transport,
        resolver=_public_resolver,
    )
    assert ct_res.status == "ok"
    assert ct_res.normalized_data["cert_count"] == 2
    assert ct_res.normalized_data["issuers"] == ["C=US, O=Let's Encrypt, CN=R10"]
    assert ct_res.normalized_data["sans"] == ["evil.example", "www.evil.example"]


def test_opsec_blocks_private_ip_url_private_host_and_hash_without_network() -> None:
    calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(500)

    transport = httpx.MockTransport(handler)

    rfc1918 = run_provider_for_ioc(
        "rdap",
        ioc_type="ipv4",
        normalized_value="10.0.0.5",
        transport=transport,
        resolver=_public_resolver,
    )
    assert rfc1918.status == "unsupported"
    assert "Non-routable internal IP" in (rfc1918.limitations or "")

    url_private = run_provider_for_ioc(
        "dns_doh",
        ioc_type="url",
        normalized_value="http://192.168.1.10/admin",
        transport=transport,
        resolver=_public_resolver,
    )
    assert url_private.status == "unsupported"
    assert "Non-routable internal IP" in (url_private.limitations or "")

    hash_res = run_provider_for_ioc(
        "rdap",
        ioc_type="sha256",
        normalized_value="a" * 64,
        transport=transport,
        resolver=_public_resolver,
    )
    assert hash_res.status == "unsupported"
    assert "unknown does not imply benign" in (hash_res.limitations or "")
    assert calls == 0


def test_rate_limit_timeout_and_ssrf_redirect_handling() -> None:
    def rl_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(429)

    rl = run_provider_for_ioc(
        "rdap",
        ioc_type="domain",
        normalized_value="example.org",
        transport=httpx.MockTransport(rl_handler),
        resolver=_public_resolver,
    )
    assert rl.status == "rate_limited"
    assert rl.http_status == 429

    def timeout_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out")

    to = run_provider_for_ioc(
        "tls_ct_crtsh",
        ioc_type="domain",
        normalized_value="example.org",
        transport=httpx.MockTransport(timeout_handler),
        resolver=_public_resolver,
    )
    assert to.status == "timeout"

    metadata_hit = False

    def redirect_handler(request: httpx.Request) -> httpx.Response:
        nonlocal metadata_hit
        if "169.254.169.254" in str(request.url):
            metadata_hit = True
            return httpx.Response(200, text="secret")
        return httpx.Response(
            302,
            headers={"Location": "http://169.254.169.254/latest/meta-data"},
        )

    ssrf = run_provider_for_ioc(
        "rdap",
        ioc_type="domain",
        normalized_value="example.org",
        transport=httpx.MockTransport(redirect_handler),
        resolver=_public_resolver,
    )
    assert ssrf.status == "ssrf_blocked"
    assert metadata_hit is False


def test_ttl_cache_reuse_vs_force_refresh(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, json={"Answer": [{"data": "ptr.example.net."}]})

    transport = httpx.MockTransport(handler)
    org_id = uuid4()
    user_id = uuid4()
    ioc = IOC(
        id=uuid4(),
        organization_id=org_id,
        ioc_type="ipv4",
        raw_value="93.184.216.34",
        normalized_value="93.184.216.34",
        defanged_value="93[.]184[.]216[.]34",
        source_name="SOC",
    )
    audit_calls: list[dict[str, object]] = []
    monkeypatch.setattr(
        enrichment_service, "record_audit_event", lambda *_a, **kw: audit_calls.append(kw)
    )

    now = datetime.now(UTC)
    fresh_rec = IOCEnrichmentRecord(
        id=uuid4(),
        organization_id=org_id,
        ioc_id=ioc.id,
        provider="reverse_dns",
        lookup_target="93.184.216.34",
        status="ok",
        summary="Cached PTR",
        normalized_data={"hostnames": ["cached.example.net"]},
        epistemic_label="source_claim",
        duration_ms=5,
        queried_at=now - timedelta(hours=1),
        expires_at=now + timedelta(hours=23),
    )

    fake_db = MagicMock()
    fake_db.execute.return_value.scalars.return_value.all.return_value = [fresh_rec]

    run_cached, pairs_cached = enrich_org_ioc(
        fake_db,
        ioc=ioc,
        actor_org_id=org_id,
        actor_user_id=user_id,
        providers=["reverse_dns"],
        force_refresh=False,
        transport=transport,
        resolver=_public_resolver,
    )
    assert calls == 0
    assert run_cached.status == "ok"
    assert pairs_cached[0][1] is True
    assert pairs_cached[0][0] is fresh_rec

    run_forced, pairs_forced = enrich_org_ioc(
        fake_db,
        ioc=ioc,
        actor_org_id=org_id,
        actor_user_id=user_id,
        providers=["reverse_dns"],
        force_refresh=True,
        transport=transport,
        resolver=_public_resolver,
    )
    assert calls == 1
    assert run_forced.status == "ok"
    assert pairs_forced[0][1] is False
    assert audit_calls[0]["action"] == "enrichment.ioc_completed"
    assert len(audit_calls) == 2


def test_enrichment_endpoints_rbac_csrf_and_cross_org_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(enrichment_router, "set_tenant_context", lambda *_a, **_kw: None)

    viewer_client, _, _ = _build_client("viewer")
    provs = viewer_client.get("/api/v1/enrichment/providers")
    assert provs.status_code == 200
    assert len(provs.json()["providers"]) == 5
    assert all(p["zero_key"] is True for p in provs.json()["providers"])

    # Viewer blocked from enriching
    assert (
        viewer_client.post(
            f"/api/v1/enrichment/iocs/{uuid4()}",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={},
        ).status_code
        == 403
    )

    # Analyst missing CSRF blocked
    analyst_client, analyst, sess = _build_client("analyst")
    assert analyst_client.post(f"/api/v1/enrichment/iocs/{uuid4()}", json={}).status_code == 403

    # Cross-org / missing IOC returns 404
    analyst_client.app.dependency_overrides[require_csrf] = lambda: (sess, analyst)  # type: ignore[attr-defined]
    fake_db = MagicMock()
    fake_db.execute.return_value.scalar_one_or_none.return_value = None
    analyst_client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]
    assert (
        analyst_client.post(
            f"/api/v1/enrichment/iocs/{uuid4()}",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={},
        ).status_code
        == 404
    )

    # Happy path POST returns notice when unsupported record emitted
    ioc_id = uuid4()
    assert analyst.organization_id is not None
    ioc = IOC(
        id=ioc_id,
        organization_id=analyst.organization_id,
        ioc_type="sha256",
        raw_value="b" * 64,
        normalized_value="b" * 64,
        defanged_value="b" * 64,
        source_name="SOC",
    )
    now = datetime.now(UTC)

    def _fake_enrich(_db: object, **_kw: object) -> tuple[IOCEnrichmentRun, list[object]]:
        run = IOCEnrichmentRun(
            id=uuid4(),
            organization_id=analyst.organization_id,
            ioc_id=ioc.id,
            providers_requested=["dns_doh"],
            status="unavailable",
            succeeded_count=0,
            no_data_count=0,
            unsupported_count=1,
            failed_count=0,
            duration_ms=2,
            started_at=now,
            finished_at=now,
        )
        rec = IOCEnrichmentRecord(
            id=uuid4(),
            organization_id=analyst.organization_id,
            ioc_id=ioc.id,
            provider="dns_doh",
            lookup_target=ioc.normalized_value,
            status="unsupported",
            summary="Hash skipped",
            normalized_data={},
            limitations="No zero-key free provider configured.",
            epistemic_label="source_claim",
            duration_ms=0,
            queried_at=now,
        )
        return run, [(rec, False)]

    monkeypatch.setattr(enrichment_router, "enrich_org_ioc", _fake_enrich)
    fake_db.execute.return_value.scalar_one_or_none.return_value = ioc

    resp = analyst_client.post(
        f"/api/v1/enrichment/iocs/{ioc_id}",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"providers": ["dns_doh"], "force_refresh": False},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["has_unavailable_data"] is True
    assert "never be treated" in (body["data_integrity_notice"] or "")
    assert body["run"]["status"] == "unavailable"
