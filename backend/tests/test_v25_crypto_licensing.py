from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.crypto_vault import (
    CIPHERTEXT_PREFIX,
    decrypt_secret,
    encrypt_secret,
    mask_secret,
)
from app.core.database import DatabaseManager
from app.core.licensing import (
    generate_ed25519_keypair,
    sign_license_payload,
    verify_license_token,
)
from app.db.models import User, UserSession
from app.main import create_app
from app.modules.auth.dependencies import get_current_session
from app.modules.security.crypto import hash_token_sha256


def test_aes256_gcm_roundtrip_and_tamper_detection() -> None:
    key = "unit-test-master-key-256"
    secret = "shodan_live_secret_123456"
    token = encrypt_secret(secret, master_key=key)
    assert token.startswith(CIPHERTEXT_PREFIX)
    assert token != secret
    # Idempotent double-encrypt
    assert encrypt_secret(token, master_key=key) == token
    # Round-trip decrypt
    assert decrypt_secret(token, master_key=key) == secret
    # Legacy plaintext passthrough
    assert decrypt_secret("legacy-plain", master_key=key) == "legacy-plain"
    # Wrong key fails
    with pytest.raises(ValueError, match="authentication failed"):
        decrypt_secret(token, master_key="wrong-key")
    # Tampered ciphertext fails
    flipped = token[:-2] + ("AA" if not token.endswith("AA") else "BB")
    with pytest.raises(ValueError):
        decrypt_secret(flipped, master_key=key)
    # Masking never leaks full key
    assert mask_secret(secret) == "****3456"
    assert mask_secret("") is None


def test_ed25519_license_valid_expired_and_tampered() -> None:
    priv, pub = generate_ed25519_keypair()
    future = (datetime.now(UTC) + timedelta(days=30)).isoformat().replace("+00:00", "Z")
    payload = {
        "client_name": "Acme SOC",
        "plan": "pro",
        "max_users": 25,
        "expires_at": future,
        "enabled_modules": ["M11", "M12", "M30"],
    }
    token = sign_license_payload(payload, priv)
    verified = verify_license_token(token, pub)
    assert verified["valid"] is True
    assert verified["plan"] == "pro"
    assert verified["client_name"] == "Acme SOC"

    # Expired token fails
    expired_payload = {
        **payload,
        "expires_at": (datetime.now(UTC) - timedelta(days=2)).isoformat().replace("+00:00", "Z"),
    }
    expired_token = sign_license_payload(expired_payload, priv)
    with pytest.raises(ValueError, match="expired"):
        verify_license_token(expired_token, pub)

    # Tampered token fails
    p_part, sig_part = token.split(".")
    bad_sig = sig_part[:-2] + ("AA" if not sig_part.endswith("AA") else "BB")
    with pytest.raises(ValueError):
        verify_license_token(f"{p_part}.{bad_sig}", pub)


def test_license_status_endpoint_dev_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("THREATNEX_LICENSE_MODE", "dev")
    monkeypatch.delenv("THREATNEX_LICENSE_PUBLIC_KEY", raising=False)

    oid, uid = uuid4(), uuid4()
    user = User(
        id=uid,
        organization_id=oid,
        email="owner@threatnex.local",
        display_name="Owner",
        password_hash="x",
        role="admin",
        is_active=True,
    )
    sess = UserSession(
        id=uuid4(),
        user_id=uid,
        organization_id=oid,
        token_hash=hash_token_sha256("tok"),
        csrf_token_hash=hash_token_sha256("csrf-v25"),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    settings = Settings(_env_file=None, env="test", database_url="")
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    app.dependency_overrides[get_current_session] = lambda: (sess, user)

    client = TestClient(app)
    resp = client.get("/api/v1/license/status")
    assert resp.status_code == 200
    data = resp.json()
    assert data["valid"] is True
    assert data["plan"] == "owner"
    assert data["mode"] == "dev"
