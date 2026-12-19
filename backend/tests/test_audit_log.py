from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import AuditLog, User, UserSession
from app.main import create_app
from app.modules.audit import service as audit_service
from app.modules.auth.dependencies import (
    SESSION_COOKIE_NAME,
    get_auth_db_session,
    get_current_session,
)
from app.modules.security.crypto import hash_token_sha256


def _build_client(role: str) -> tuple[TestClient, User]:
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
        csrf_token_hash=hash_token_sha256("csrf"),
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
    return client, user


def test_audit_endpoint_is_read_only_and_enforces_admin_rbac() -> None:
    viewer_client, _ = _build_client("viewer")
    analyst_client, _ = _build_client("analyst")
    admin_client, _ = _build_client("admin")

    assert viewer_client.get("/api/v1/audit").status_code == 403
    assert analyst_client.get("/api/v1/audit").status_code == 403
    assert admin_client.post("/api/v1/audit", json={}).status_code == 405
    assert admin_client.delete("/api/v1/audit").status_code == 405


def test_audit_query_filters_pagination_and_redaction(monkeypatch: pytest.MonkeyPatch) -> None:
    admin_client, admin = _build_client("admin")
    entry = AuditLog(
        id=uuid4(),
        organization_id=admin.organization_id,
        actor_user_id=admin.id,
        action="user.invited",
        target_type="user",
        target_id="target-42",
        details={"email": "new@threatnex.local", "password": "MustBeRedactedInResponse"},
        created_at=datetime.now(UTC),
    )

    monkeypatch.setattr(
        audit_service,
        "set_tenant_context",
        lambda *_a, **_kw: None,
    )

    class _FakeExecResult:
        def __init__(self, val: object) -> None:
            self._val = val

        def scalar_one(self) -> object:
            return self._val

        def scalars(self) -> _FakeExecResult:
            return self

        def all(self) -> list[AuditLog]:
            return [entry]

    calls = {"n": 0}

    def _fake_execute(_stmt: object) -> _FakeExecResult:
        calls["n"] += 1
        return _FakeExecResult(3 if calls["n"] == 1 else [entry])

    fake_db = MagicMock()
    fake_db.execute.side_effect = _fake_execute
    admin_client.app.dependency_overrides[get_auth_db_session] = lambda: fake_db  # type: ignore[attr-defined]

    resp = admin_client.get("/api/v1/audit?action=user.invited&target_type=user&limit=1&offset=0")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 3
    assert body["limit"] == 1
    assert body["offset"] == 0
    assert body["has_more"] is True
    assert body["items"][0]["action"] == "user.invited"
    assert body["items"][0]["details"]["password"] == "[REDACTED]"
    assert "MustBeRedactedInResponse" not in resp.text

    # Invalid pagination & inverted date range rejected
    assert admin_client.get("/api/v1/audit?limit=500").status_code == 422
    bad_range = admin_client.get(
        "/api/v1/audit?date_from=2026-12-20T00:00:00Z&date_to=2026-12-19T00:00:00Z"
    )
    assert bad_range.status_code == 400
    assert bad_range.json()["error"]["code"] == "INVALID_DATE_RANGE"
