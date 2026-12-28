from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.crypto_vault import CIPHERTEXT_PREFIX, encrypt_secret
from app.core.database import DatabaseManager
from app.db.models import User, UserSession
from app.main import create_app
from app.modules.auth.dependencies import get_current_session
from app.modules.security.crypto import hash_token_sha256

_ENV_VARS = (
    "ABUSECH_AUTH_KEY",
    "VT_API_KEY",
    "GREYNOISE_API_KEY",
    "ABUSEIPDB_API_KEY",
)


def _make_client() -> TestClient:
    oid, uid = uuid4(), uuid4()
    user = User(
        id=uid,
        organization_id=oid,
        email="analyst@threatnex.local",
        display_name="Analyst",
        password_hash="x",
        role="analyst",
        is_active=True,
    )
    sess = UserSession(
        id=uuid4(),
        user_id=uid,
        organization_id=oid,
        token_hash=hash_token_sha256("tok-p3"),
        csrf_token_hash=hash_token_sha256("csrf-p3"),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    settings = Settings(_env_file=None, env="test", database_url="")
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    return TestClient(app)


def test_integrations_status_unconfigured(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in _ENV_VARS:
        monkeypatch.delenv(var, raising=False)

    client = _make_client()
    resp = client.get("/api/v1/enrichment/integrations-status")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 4
    assert body["configured_count"] == 0
    assert body["cache_ttl_seconds"] == 86400
    assert body["offline_fallback"] is True

    by_id = {p["id"]: p for p in body["providers"]}
    assert set(by_id.keys()) == {"malwarebazaar", "virustotal", "greynoise", "abuseipdb"}
    for provider in body["providers"]:
        assert provider["configured"] is False
        assert provider["masked_key"] is None
        assert provider["encrypted"] is False
        assert provider["cache_ttl_seconds"] == 86400
        assert provider["offline_fallback"] is True


def test_integrations_status_masks_plaintext_and_encrypted_keys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for var in _ENV_VARS:
        monkeypatch.delenv(var, raising=False)

    raw_vt = "vt_super_secret_key_9876"
    raw_abuse = "abuse_secret_token_4321"
    monkeypatch.setenv("THREATNEX_MASTER_KEY", "phase3-unit-test-key")
    monkeypatch.setenv("VT_API_KEY", raw_vt)
    monkeypatch.setenv("ABUSEIPDB_API_KEY", encrypt_secret(raw_abuse))

    client = _make_client()
    resp = client.get("/api/v1/enrichment/integrations-status")
    assert resp.status_code == 200
    raw_text = resp.text
    assert raw_vt not in raw_text
    assert raw_abuse not in raw_text
    assert CIPHERTEXT_PREFIX not in raw_text

    body = resp.json()
    assert body["configured_count"] == 2
    by_id = {p["id"]: p for p in body["providers"]}

    assert by_id["virustotal"]["configured"] is True
    assert by_id["virustotal"]["encrypted"] is False
    assert by_id["virustotal"]["masked_key"] == "****9876"

    assert by_id["abuseipdb"]["configured"] is True
    assert by_id["abuseipdb"]["encrypted"] is True
    assert by_id["abuseipdb"]["masked_key"] == "****4321"

    assert by_id["malwarebazaar"]["configured"] is False
    assert by_id["greynoise"]["configured"] is False
