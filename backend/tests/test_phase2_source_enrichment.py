from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.crypto_vault import decrypt_secret, encrypt_secret, mask_secret
from app.core.database import DatabaseManager
from app.db.models import User, UserSession
from app.main import create_app
from app.modules.auth.dependencies import get_current_session
from app.modules.security.crypto import hash_token_sha256
from app.modules.sources.catalog_60 import load_sources_catalog_60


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
        token_hash=hash_token_sha256("tok"),
        csrf_token_hash=hash_token_sha256("csrf-p2"),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    settings = Settings(_env_file=None, env="test", database_url="")
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    app.dependency_overrides[get_current_session] = lambda: (sess, user)
    return TestClient(app)


def test_catalog_region_scope_and_metadata_fields() -> None:
    items = load_sources_catalog_60()
    assert len(items) == 60
    for item in items:
        assert item["region_scope"] in {"Global", "India", "Both"}
        assert isinstance(item["trust_score"], int)
        assert item["polling_interval"]
        assert item["region_tag"]

    client = _make_client()
    all_resp = client.get("/api/v1/sources/catalog-60")
    assert all_resp.status_code == 200
    data = all_resp.json()
    assert data["total"] == 60
    assert data["india_count"] > 0
    assert data["global_count"] > 0

    india_resp = client.get("/api/v1/sources/catalog-60?region_scope=India")
    assert india_resp.status_code == 200
    india_items = india_resp.json()["items"]
    assert len(india_items) > 0
    assert all(i["region_scope"] in {"India", "Both"} for i in india_items)

    t1_resp = client.get("/api/v1/sources/catalog-60?tier=tier1")
    assert t1_resp.status_code == 200
    assert t1_resp.json()["total"] == 24


def test_integration_secret_encryption_and_masking() -> None:
    key = "phase2-test-key"
    raw = "vt_live_9876543210"
    enc = encrypt_secret(raw, master_key=key)
    assert enc.startswith("enc:v1:")
    assert decrypt_secret(enc, master_key=key) == raw
    assert mask_secret(raw) == "****3210"
