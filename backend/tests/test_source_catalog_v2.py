from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import User, UserSession
from app.main import create_app
from app.modules.auth.dependencies import get_auth_db_session, get_current_session
from app.modules.security.crypto import hash_token_sha256
from app.modules.sources.catalog_v2 import load_source_catalog_v2


def _make_client(*, authenticated: bool) -> TestClient:
    settings = Settings(_env_file=None, env="test", database_url="")
    app = create_app(settings=settings, db_manager=DatabaseManager(settings))
    app.dependency_overrides[get_auth_db_session] = lambda: MagicMock()
    if authenticated:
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
            token_hash=hash_token_sha256("tok-cat-v2"),
            csrf_token_hash=hash_token_sha256("csrf-cat-v2"),
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
        app.dependency_overrides[get_current_session] = lambda: (sess, user)
    return TestClient(app)


def test_source_catalog_v2_structure_and_idempotence() -> None:
    first = load_source_catalog_v2()
    second = load_source_catalog_v2()
    assert first == second
    assert len(first) == 92

    expected_tiers = {1: 20, 2: 30, 3: 7, 4: 14, 5: 16, 6: 5}
    for tier, expected_count in expected_tiers.items():
        actual = [i for i in first if i["tier"] == tier]
        assert len(actual) == expected_count

    for item in first:
        if item["tier"] == 4:
            assert item["raw_ttl_hours"] in {48, 72}
        if item["tier"] == 6:
            assert item["pii_prohibited"] is True


def test_source_catalog_v2_endpoint_auth_and_counts() -> None:
    anon = _make_client(authenticated=False)
    assert anon.get("/api/v1/sources/catalog-v2").status_code == 401

    client = _make_client(authenticated=True)
    resp = client.get("/api/v1/sources/catalog-v2")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 92
    assert body["tier_counts"] == {
        "tier_1": 20,
        "tier_2": 30,
        "tier_3": 7,
        "tier_4": 14,
        "tier_5": 16,
        "tier_6": 5,
    }
    assert sum(body["ingestion_mode_counts"].values()) == 92

    t6 = client.get("/api/v1/sources/catalog-v2?tier=6")
    assert t6.status_code == 200
    assert t6.json()["total"] == 5
    assert all(i["pii_prohibited"] is True for i in t6.json()["items"])

    enr = client.get("/api/v1/sources/catalog-v2?ingestion_mode=enrichment_only")
    assert enr.status_code == 200
    assert enr.json()["total"] == 3
