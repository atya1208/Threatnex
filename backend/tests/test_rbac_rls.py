from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import AuditLog, User, UserSession
from app.db.rls import clear_tenant_context, set_tenant_context, tenant_context_scope
from app.main import create_app
from app.modules.auth.dependencies import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    get_auth_db_session,
    get_current_session,
)
from app.modules.security.crypto import hash_token_sha256
from app.modules.users import service as users_service
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, has_permission


def test_rbac_permission_matrix_is_fail_closed() -> None:
    assert has_permission("admin", Permission.USERS_MANAGE) is True
    assert has_permission("admin", Permission.AUDIT_READ) is True
    assert has_permission("analyst", Permission.USERS_READ) is True
    assert has_permission("analyst", Permission.USERS_MANAGE) is False
    assert has_permission("viewer", Permission.INTEL_READ) is True
    assert has_permission("viewer", Permission.USERS_READ) is False
    assert has_permission("viewer", Permission.USERS_MANAGE) is False
    assert has_permission("superadmin", Permission.USERS_MANAGE) is False
    assert has_permission(None, Permission.INTEL_READ) is False
    assert has_permission("", Permission.INTEL_READ) is False


def test_rls_context_helper_validates_uuid_and_clears() -> None:
    fake_db = MagicMock()
    org_id = uuid4()
    actor_id = uuid4()

    with tenant_context_scope(fake_db, org_id, actor_user_id=actor_id):
        assert fake_db.execute.call_count == 3

    # Clears org, actor, actor_role, and auth_lookup_mode on exit
    assert fake_db.execute.call_count == 7

    with pytest.raises(ValueError):
        set_tenant_context(fake_db, "not-a-uuid")

    clear_tenant_context(fake_db)
    assert fake_db.execute.call_count == 11


def test_audit_event_redacts_nested_secrets() -> None:
    fake_db = MagicMock()
    entry = record_audit_event(
        fake_db,
        organization_id=uuid4(),
        actor_user_id=uuid4(),
        action="user.invited",
        target_type="user",
        target_id="u-1",
        details={
            "email": "a@example.local",
            "password": "PlainPasswordMustBeRedacted",
            "nested": {"api_token": "tok-123"},
        },
    )
    assert isinstance(entry, AuditLog)
    assert entry.details["password"] == "[REDACTED]"
    assert entry.details["nested"]["api_token"] == "[REDACTED]"  # type: ignore[index]
    assert entry.details["email"] == "a@example.local"


def test_last_admin_protection_and_session_revocation(monkeypatch: pytest.MonkeyPatch) -> None:
    org_id = uuid4()
    admin = User(
        id=uuid4(),
        organization_id=org_id,
        email="admin@threatnex.local",
        display_name="Admin One",
        role="admin",
        is_active=True,
        created_at=datetime.now(UTC),
    )
    analyst = User(
        id=uuid4(),
        organization_id=org_id,
        email="analyst@threatnex.local",
        display_name="Analyst",
        role="analyst",
        is_active=True,
        created_at=datetime.now(UTC),
    )
    fake_db = MagicMock()
    revoked_calls: list[object] = []

    monkeypatch.setattr(users_service, "_lock_active_admin_ids", lambda _db, _org: [admin.id])
    monkeypatch.setattr(
        users_service,
        "_get_org_user_for_update",
        lambda _db, _org, uid: admin if uid == admin.id else analyst,
    )
    monkeypatch.setattr(
        users_service,
        "revoke_all_user_sessions",
        lambda _db, uid, *, revoked_at: revoked_calls.append((uid, revoked_at)) or 2,
    )
    monkeypatch.setattr(users_service, "set_tenant_context", lambda *_a, **_kw: None)
    monkeypatch.setattr(users_service, "record_audit_event", lambda *_a, **_kw: None)

    # Cannot demote or deactivate the last active admin
    with pytest.raises(users_service.UserMgmtError) as demote_exc:
        users_service.change_user_role(
            fake_db,
            actor=admin,
            target_user_id=admin.id,
            new_role="analyst",
        )
    assert demote_exc.value.status_code == 409
    assert demote_exc.value.code == "LAST_ADMIN_PROTECTED"

    with pytest.raises(users_service.UserMgmtError) as deact_exc:
        users_service.change_user_status(
            fake_db,
            actor=admin,
            target_user_id=admin.id,
            is_active=False,
        )
    assert deact_exc.value.status_code == 409
    assert deact_exc.value.code == "LAST_ADMIN_PROTECTED"

    # Demoting analyst -> viewer revokes all active sessions immediately
    updated, revoked = users_service.change_user_role(
        fake_db,
        actor=admin,
        target_user_id=analyst.id,
        new_role="viewer",
    )
    assert updated.role == "viewer"
    assert revoked == 2
    assert len(revoked_calls) == 1


def test_users_endpoint_enforces_rbac_and_csrf(monkeypatch: pytest.MonkeyPatch) -> None:
    org_id = uuid4()
    viewer = User(
        id=uuid4(),
        organization_id=org_id,
        email="viewer@threatnex.local",
        display_name="Viewer",
        role="viewer",
        is_active=True,
        created_at=datetime.now(UTC),
    )
    csrf_token = "csrf-test-token-123456"
    sess = UserSession(
        id=uuid4(),
        user_id=viewer.id,
        organization_id=org_id,
        token_hash=hash_token_sha256("raw-token"),
        csrf_token_hash=hash_token_sha256(csrf_token),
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
    app.dependency_overrides[get_current_session] = lambda: (sess, viewer)
    client = TestClient(app)
    client.cookies.set(SESSION_COOKIE_NAME, "raw-token")

    # Viewer cannot list or invite members (403)
    assert client.get("/api/v1/users").status_code == 403
    assert (
        client.patch(
            f"/api/v1/users/{uuid4()}/role",
            json={"role": "admin"},
            headers={CSRF_HEADER_NAME: csrf_token},
        ).status_code
        == 403
    )

    # Admin without CSRF header is blocked (403)
    viewer.role = "admin"
    assert (
        client.patch(f"/api/v1/users/{uuid4()}/role", json={"role": "analyst"}).status_code == 403
    )
