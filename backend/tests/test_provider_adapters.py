from __future__ import annotations

import importlib
import json
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import (
    IOC,
    EnrichmentProviderConfig,
    User,
    UserSession,
    Vulnerability,
)
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    get_auth_db_session,
    get_current_session,
    require_csrf,
)
from app.modules.enrichment.adapter_base import (
    is_secret_configured,
    validate_secret_env_var_name,
)
from app.modules.enrichment.providers import ADAPTER_INSTANCES
from app.modules.enrichment.registry import (
    STARTER_BY_KEY,
    STARTER_PROVIDER_SPECS,
    check_daily_quota_available,
    ensure_org_provider_catalog,
    record_provider_usage_and_health,
    serialize_provider_config,
)
from app.modules.enrichment.service import enrich_org_ioc
from app.modules.enrichment.vuln_adapters import (
    CisaKevAdapter,
    FirstEpssAdapter,
    enrich_vulnerability_epss_and_kev,
)
from app.modules.security.crypto import hash_token_sha256

enr_router = importlib.import_module("app.modules.enrichment.router")


class _Res:
    def __init__(self, value: object = None, rows: list[object] | None = None) -> None:
        self._value = value
        self._rows = rows if rows is not None else []

    def scalar_one(self) -> object:
        return self._value

    def scalar_one_or_none(self) -> object:
        return self._value

    def scalars(self) -> _Res:
        return self

    def all(self) -> list[object]:
        return self._rows


def _public_resolver(_host: str, _port: int) -> list[str]:
    return ["93.184.216.34"]


def _build_client(
    role: str, *, with_csrf_override: bool = False
) -> tuple[TestClient, User, MagicMock]:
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
    if with_csrf_override:
        app.dependency_overrides[require_csrf] = lambda: (sess, user)
    client = TestClient(app)
    client.cookies.set(SESSION_COOKIE_NAME, "tok")
    return client, user, fake_db


def test_secret_env_var_validation_rejects_raw_keys() -> None:
    assert validate_secret_env_var_name("ABUSECH_AUTH_KEY") == "ABUSECH_AUTH_KEY"
    assert validate_secret_env_var_name(None) is None
    for bad in (
        "sk-1234567890abcdef",
        "AIzaSyFakeKeyValue123456",
        "ghp_1234567890abcdef",
        "lowercase_key",
        "HAS SPACE",
        "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2yZ3a",
    ):
        with pytest.raises(ValueError):
            validate_secret_env_var_name(bad)


def test_starter_catalog_and_m22_adapter_wrappers() -> None:
    assert len(ADAPTER_INSTANCES) == 5
    keys = {s.adapter_key for s in STARTER_PROVIDER_SPECS}
    assert {
        "dns_doh",
        "reverse_dns",
        "rdap",
        "asn_geo_cymru",
        "tls_ct_crtsh",
        "first_epss",
        "cisa_kev",
        "abusech_threatfox",
        "abusech_urlhaus",
        "abusech_malwarebazaar",
        "nist_nvd_v2",
        "abusech_feodo_tracker",
        "virustotal",
    }.issubset(keys)
    # Zero-key enabled by default; key-required & Feodo disabled by default
    assert STARTER_BY_KEY["first_epss"].is_enabled_default is True
    assert STARTER_BY_KEY["cisa_kev"].is_enabled_default is True
    assert STARTER_BY_KEY["abusech_threatfox"].is_enabled_default is False
    assert STARTER_BY_KEY["abusech_threatfox"].auth_mode == "api_key_env"
    assert STARTER_BY_KEY["abusech_feodo_tracker"].is_enabled_default is False

    db = MagicMock()
    db.execute.return_value = _Res(rows=[])
    rows = ensure_org_provider_catalog(db, uuid4())
    assert len(rows) == len(STARTER_PROVIDER_SPECS)
    db.commit.assert_called_once()


def test_first_epss_and_cisa_kev_adapters_mocked(monkeypatch: pytest.MonkeyPatch) -> None:
    org_id = uuid4()
    actor_id = uuid4()
    vuln = Vulnerability(
        id=uuid4(),
        organization_id=org_id,
        cve_id="CVE-2026-1111",
        title="Mock RCE",
        is_kev=False,
        exploitation_status="unknown",
        cwe_ids=[],
        source_name="Internal",
    )

    def _ok_transport(req: httpx.Request) -> httpx.Response:
        if req.url.host == "api.first.org":
            return httpx.Response(
                200,
                text=json.dumps(
                    {
                        "status": "OK",
                        "data": [
                            {
                                "cve": "CVE-2026-1111",
                                "epss": "0.8721",
                                "percentile": "0.991",
                                "date": "2026-12-18",
                            }
                        ],
                    }
                ),
            )
        if req.url.host == "www.cisa.gov":
            return httpx.Response(
                200,
                text=json.dumps(
                    {
                        "vulnerabilities": [
                            {
                                "cveID": "CVE-2026-1111",
                                "dueDate": "2027-01-10",
                                "knownRansomwareCampaignUse": "Known",
                                "cwes": ["CWE-78"],
                                "requiredAction": "Patch immediately",
                            }
                        ]
                    }
                ),
            )
        raise AssertionError(f"Unexpected host: {req.url.host}")

    epss_cfg = EnrichmentProviderConfig(
        organization_id=org_id,
        adapter_key="first_epss",
        display_name="FIRST EPSS",
        category="vulnerability",
        official_endpoint="https://api.first.org/data/v1/epss",
        is_enabled=True,
        timeout_seconds=5,
        max_retries=0,
        quota_per_day=10,
        daily_requests_used=0,
    )
    kev_cfg = EnrichmentProviderConfig(
        organization_id=org_id,
        adapter_key="cisa_kev",
        display_name="CISA KEV",
        category="vulnerability",
        official_endpoint="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        is_enabled=True,
        timeout_seconds=5,
        max_retries=0,
        quota_per_day=10,
        daily_requests_used=0,
    )
    db = MagicMock()
    db.execute.side_effect = [_Res(rows=[epss_cfg, kev_cfg]), _Res(rows=[epss_cfg, kev_cfg])]
    monkeypatch.setattr(
        "app.modules.enrichment.vuln_adapters.ensure_org_provider_catalog",
        lambda *_a, **_kw: [epss_cfg, kev_cfg],
    )
    results = enrich_vulnerability_epss_and_kev(
        db,
        vuln=vuln,
        org_id=org_id,
        actor_user_id=actor_id,
        transport=httpx.MockTransport(_ok_transport),
        resolver=_public_resolver,
    )
    assert [r.status for r in results] == ["ok", "ok"]
    assert vuln.epss_score == pytest.approx(0.8721)
    assert vuln.epss_percentile == pytest.approx(0.991)
    assert vuln.is_kev is True
    assert vuln.exploitation_status == "known_exploited"
    assert "CWE-78" in (vuln.cwe_ids or [])
    assert epss_cfg.daily_requests_used == 1
    assert epss_cfg.last_health_status == "healthy"

    # no_data / timeout / 429 semantics
    r_429 = FirstEpssAdapter().lookup(
        "CVE-2026-2222",
        transport=httpx.MockTransport(lambda _r: httpx.Response(429, text="rate limit")),
        resolver=_public_resolver,
        max_retries=0,
    )
    assert r_429.status == "quota_exhausted"

    def _timeout(_r: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout")

    r_to = FirstEpssAdapter().lookup(
        "CVE-2026-2222",
        transport=httpx.MockTransport(_timeout),
        resolver=_public_resolver,
        max_retries=0,
    )
    assert r_to.status == "timeout"

    r_nodata = CisaKevAdapter().lookup(
        "CVE-2099-0001",
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(200, text=json.dumps({"vulnerabilities": []}))
        ),
        resolver=_public_resolver,
        max_retries=0,
    )
    assert r_nodata.status == "no_data"


def test_confidential_ioc_privacy_gate_and_quota_exhaustion() -> None:
    org_id = uuid4()
    actor_id = uuid4()
    ioc = IOC(
        id=uuid4(),
        organization_id=org_id,
        ioc_type="domain",
        raw_value="secret.internal-case.test",
        normalized_value="secret.internal-case.test",
        defanged_value="secret[.]internal-case[.]test",
        classification="tlp_red",
        source_name="Incident Response",
    )
    cfg = EnrichmentProviderConfig(
        organization_id=org_id,
        adapter_key="dns_doh",
        display_name="DoH",
        category="enrichment",
        official_endpoint="https://dns.google/resolve",
        is_enabled=True,
        privacy_classification="public_lookup",
        requires_analyst_confirmation_for_confidential=True,
        quota_per_day=5,
        daily_requests_used=5,
        quota_window_date=datetime.now(UTC).strftime("%Y-%m-%d"),
    )
    db = MagicMock()

    # Blocked without confirmation -> 409 PRIVACY_CONFIRMATION_REQUIRED
    with pytest.raises(HTTPException) as exc_info:
        enrich_org_ioc(
            db,
            ioc=ioc,
            actor_org_id=org_id,
            actor_user_id=actor_id,
            providers=["dns_doh"],
            enforce_privacy_gate=True,
            confirm_public_lookup=False,
            provider_configs={"dns_doh": cfg},
        )
    assert exc_info.value.status_code == 409
    assert isinstance(exc_info.value.detail, dict)
    assert exc_info.value.detail["code"] == "PRIVACY_CONFIRMATION_REQUIRED"

    # Confirmed proceeds, then quota exhaustion kicks in without calling network
    assert check_daily_quota_available(cfg) is False
    db.execute.return_value = _Res(rows=[])
    run, pairs = enrich_org_ioc(
        db,
        ioc=ioc,
        actor_org_id=org_id,
        actor_user_id=actor_id,
        providers=["dns_doh"],
        enforce_privacy_gate=True,
        confirm_public_lookup=True,
        provider_configs={"dns_doh": cfg},
    )
    assert pairs[0][0].status == "quota_exhausted"
    assert run.failed_count == 1

    # Health state transitions
    record_provider_usage_and_health(cfg, result_status="quota_exhausted", error_summary="429")
    assert cfg.last_health_status == "rate_limited"


def test_catalog_admin_rbac_missing_key_409_and_no_secret_leak(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(enr_router, "set_tenant_context", lambda *_a, **_kw: None)
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    assert is_secret_configured("api_key_env", "ABUSECH_AUTH_KEY") is False

    # Analyst forbidden from PATCH /catalog/{key}
    analyst_client, _, _ = _build_client("analyst", with_csrf_override=True)
    assert (
        analyst_client.patch(
            "/api/v1/enrichment/catalog/abusech_threatfox",
            headers={CSRF_HEADER_NAME: "valid-csrf"},
            json={"is_enabled": True},
        ).status_code
        == 403
    )

    # Admin blocked with 409 when key env var is unset
    admin_client, admin_user, admin_db = _build_client("admin", with_csrf_override=True)
    cfg = EnrichmentProviderConfig(
        organization_id=admin_user.organization_id,
        adapter_key="abusech_threatfox",
        display_name="ThreatFox",
        category="reputation",
        official_endpoint="https://threatfox-api.abuse.ch/api/v1/",
        auth_mode="api_key_env",
        secret_env_var_name="ABUSECH_AUTH_KEY",
        is_enabled=False,
        timeout_seconds=8,
        max_retries=1,
        daily_requests_used=0,
        privacy_classification="public_lookup",
        requires_analyst_confirmation_for_confidential=True,
        last_health_status="disabled",
    )
    admin_db.execute.return_value = _Res(value=cfg)
    r_missing = admin_client.patch(
        "/api/v1/enrichment/catalog/abusech_threatfox",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"is_enabled": True},
    )
    assert r_missing.status_code == 409

    # Secret value is NEVER leaked even when configured
    secret_val = "ULTRA_SECRET_DO_NOT_LEAK_9988"
    monkeypatch.setenv("ABUSECH_AUTH_KEY", secret_val)
    ser = serialize_provider_config(cfg)
    assert ser["secret_configured"] is True
    assert secret_val not in json.dumps(ser)
    r_ok = admin_client.patch(
        "/api/v1/enrichment/catalog/abusech_threatfox",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"is_enabled": True, "timeout_seconds": 12},
    )
    assert r_ok.status_code == 200
    assert secret_val not in r_ok.text
    assert r_ok.json()["secret_configured"] is True
    assert r_ok.json()["is_enabled"] is True

    # Raw secret rejected with 422
    r_bad = admin_client.patch(
        "/api/v1/enrichment/catalog/abusech_threatfox",
        headers={CSRF_HEADER_NAME: "valid-csrf"},
        json={"secret_env_var_name": "sk-rawsecret123456"},
    )
    assert r_bad.status_code == 422
