from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.db.models import Organization, User, UserSession, WorkspaceState
from app.main import create_app
from app.modules.auth import service as auth_service
from app.modules.auth.dependencies import (
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    get_auth_db_session,
)
from app.modules.auth.router import _bootstrap_rate_limiter, _login_rate_limiter
from app.modules.security.crypto import hash_password, hash_token_sha256


class _InMemoryAuthStore:
    """Deterministic unit-test double simulating M03 auth repository without PostgreSQL."""

    def __init__(self) -> None:
        self.workspace_state: WorkspaceState | None = None
        self.orgs: dict[object, Organization] = {}
        self.users_by_email: dict[str, User] = {}
        self.sessions_by_hash: dict[str, UserSession] = {}

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            auth_service.repository,
            "get_workspace_state",
            lambda _db, for_update=False: self.workspace_state,  # noqa: ARG005
        )
        monkeypatch.setattr(
            auth_service.repository,
            "get_user_by_email_for_login",
            self._get_user_by_email,
        )
        monkeypatch.setattr(
            auth_service.repository,
            "get_active_session_by_token_hash",
            self._get_active_session,
        )
        monkeypatch.setattr(
            auth_service.repository,
            "create_bootstrap_workspace",
            self._create_bootstrap,
        )
        monkeypatch.setattr(
            auth_service.repository,
            "create_user_session",
            self._create_session,
        )
        monkeypatch.setattr(
            auth_service.repository,
            "revoke_session",
            self._revoke_session,
        )
        monkeypatch.setattr(
            auth_service.repository,
            "record_failed_login",
            self._record_failed,
        )
        monkeypatch.setattr(
            auth_service.repository,
            "record_successful_login",
            self._record_success,
        )

    def _get_user_by_email(self, _db: object, email: str) -> User | None:
        user = self.users_by_email.get(email.strip().lower())
        if user is None or not user.is_active:
            return None
        return user

    def _get_active_session(
        self,
        _db: object,
        token_hash: str,
        *,
        now: datetime,
    ) -> tuple[UserSession, User] | None:
        sess = self.sessions_by_hash.get(token_hash)
        if sess is None or sess.revoked_at is not None or sess.expires_at <= now:
            return None
        user = next((u for u in self.users_by_email.values() if u.id == sess.user_id), None)
        if user is None or not user.is_active:
            return None
        return sess, user

    def _create_bootstrap(
        self,
        _db: object,
        *,
        organization_name: str,
        organization_slug: str,
        display_name: str,
        email: str,
        password_hash: str,
        bootstrapped_at: datetime,
    ) -> tuple[Organization, User]:
        org = Organization(
            id=uuid4(),
            name=organization_name,
            slug=organization_slug,
            is_active=True,
        )
        user = User(
            id=uuid4(),
            organization_id=org.id,
            email=email,
            display_name=display_name,
            role="admin",
            password_hash=password_hash,
            failed_login_attempts=0,
            is_active=True,
        )
        self.orgs[org.id] = org
        self.users_by_email[user.email] = user
        self.workspace_state = WorkspaceState(
            id=1,
            bootstrapped=True,
            bootstrapped_at=bootstrapped_at,
            default_organization_id=org.id,
        )
        return org, user

    def _create_session(
        self,
        _db: object,
        *,
        user_id: object,
        organization_id: object,
        token_hash: str,
        csrf_token_hash: str,
        expires_at: datetime,
        user_agent: str | None,
    ) -> UserSession:
        sess = UserSession(
            id=uuid4(),
            user_id=user_id,  # type: ignore[arg-type]
            organization_id=organization_id,  # type: ignore[arg-type]
            token_hash=token_hash,
            csrf_token_hash=csrf_token_hash,
            expires_at=expires_at,
            revoked_at=None,
            user_agent=user_agent,
        )
        self.sessions_by_hash[token_hash] = sess
        return sess

    def _revoke_session(self, _db: object, sess: UserSession, *, revoked_at: datetime) -> None:
        sess.revoked_at = revoked_at

    def _record_failed(
        self,
        _db: object,
        user: User,
        *,
        max_attempts: int,
        locked_until: datetime,
    ) -> None:
        user.failed_login_attempts = int(user.failed_login_attempts or 0) + 1
        if user.failed_login_attempts >= max_attempts:
            user.locked_until = locked_until

    def _record_success(
        self,
        _db: object,
        user: User,
        *,
        login_at: datetime,
        new_password_hash: str | None = None,
    ) -> None:
        user.failed_login_attempts = 0
        user.locked_until = None
        user.last_login_at = login_at
        if new_password_hash is not None:
            user.password_hash = new_password_hash


def _make_client(store: _InMemoryAuthStore) -> TestClient:
    _login_rate_limiter.reset()
    _bootstrap_rate_limiter.reset()

    fake_db = MagicMock()
    settings = Settings(_env_file=None, env="test")
    manager = MagicMock(spec=DatabaseManager)
    manager.is_configured = True
    manager.create_session.return_value = fake_db
    manager.initialize.return_value = None
    manager.dispose.return_value = None

    app = create_app(settings=settings, db_manager=manager)
    app.dependency_overrides[get_auth_db_session] = lambda: fake_db
    return TestClient(app)


def test_auth_status_when_database_not_configured() -> None:
    client = TestClient(create_app(settings=Settings(_env_file=None, env="test")))
    resp = client.get("/api/v1/auth/status")
    assert resp.status_code == 200
    assert resp.json() == {
        "configured": False,
        "bootstrapped": False,
        "authenticated": False,
        "user": None,
        "csrf_token": None,
    }


def test_bootstrap_login_me_csrf_logout_lifecycle(monkeypatch: pytest.MonkeyPatch) -> None:
    store = _InMemoryAuthStore()
    store.install(monkeypatch)
    client = _make_client(store)

    # 1. Initially unbootstrapped
    st = client.get("/api/v1/auth/status")
    assert st.status_code == 200
    assert st.json()["bootstrapped"] is False
    assert st.json()["authenticated"] is False

    # 2. One-time bootstrap succeeds & sets HttpOnly session + CSRF cookies
    boot_payload = {
        "organization_name": "CERT Analyst Unit",
        "organization_slug": "CERT-UNIT",
        "display_name": "Lead Analyst",
        "email": "Admin@Threatnex.Local",
        "password": "StrongBootstrapPassword!42",
    }
    boot = client.post("/api/v1/auth/bootstrap", json=boot_payload)
    assert boot.status_code == 201
    boot_json = boot.json()
    assert boot_json["authenticated"] is True
    assert boot_json["user"]["email"] == "admin@threatnex.local"
    assert "password_hash" not in boot.text
    assert "token_hash" not in boot.text
    assert SESSION_COOKIE_NAME in boot.cookies
    assert CSRF_COOKIE_NAME in boot.cookies
    assert "httponly" in boot.headers["set-cookie"].lower()

    csrf_token = boot_json["csrf_token"]
    raw_session_cookie = boot.cookies[SESSION_COOKIE_NAME]
    assert hash_token_sha256(raw_session_cookie) in store.sessions_by_hash
    assert raw_session_cookie not in store.sessions_by_hash

    # 3. Second bootstrap attempt fails closed (409 Conflict)
    dup = client.post("/api/v1/auth/bootstrap", json=boot_payload)
    assert dup.status_code == 409
    assert dup.json()["error"]["code"] == "ALREADY_BOOTSTRAPPED"

    # 4. /me succeeds while authenticated
    me_ok = client.get("/api/v1/auth/me")
    assert me_ok.status_code == 200
    assert me_ok.json()["email"] == "admin@threatnex.local"
    assert "password_hash" not in me_ok.text

    # 5. Logout without CSRF header -> 403 Forbidden
    lo_missing = client.post("/api/v1/auth/logout")
    assert lo_missing.status_code == 403

    # 6. Logout with wrong CSRF header -> 403 Forbidden
    lo_bad = client.post("/api/v1/auth/logout", headers={CSRF_HEADER_NAME: "wrong-token"})
    assert lo_bad.status_code == 403

    # 7. Logout with valid CSRF header -> 200 OK & revokes session
    lo_ok = client.post("/api/v1/auth/logout", headers={CSRF_HEADER_NAME: csrf_token})
    assert lo_ok.status_code == 200
    assert lo_ok.json() == {"authenticated": False, "logged_out": True}

    # 8. Old session token is now rejected (401)
    client.cookies.set(SESSION_COOKIE_NAME, raw_session_cookie)
    assert client.get("/api/v1/auth/me").status_code == 401


def test_login_lockout_and_unknown_user_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    store = _InMemoryAuthStore()
    store.install(monkeypatch)
    user = User(
        id=uuid4(),
        organization_id=uuid4(),
        email="analyst@threatnex.local",
        display_name="Analyst",
        password_hash=hash_password("ValidAnalystPass!99"),
        failed_login_attempts=0,
        is_active=True,
        last_login_at=None,
    )
    store.users_by_email[user.email] = user
    store.workspace_state = WorkspaceState(
        id=1,
        bootstrapped=True,
        bootstrapped_at=datetime.now(UTC),
    )
    client = _make_client(store)

    # Unknown user returns 401 (no enumeration leak)
    unknown = client.post(
        "/api/v1/auth/login",
        json={"email": "nobody@threatnex.local", "password": "SomePassword!123"},
    )
    assert unknown.status_code == 401
    assert unknown.json()["error"]["code"] == "INVALID_CREDENTIALS"

    # First 4 failures return 401, 5th failure triggers 423 ACCOUNT_LOCKED
    for i in range(4):
        resp = client.post(
            "/api/v1/auth/login",
            json={"email": user.email, "password": f"WrongPass!{i}"},
        )
        assert resp.status_code == 401

    locked = client.post(
        "/api/v1/auth/login",
        json={"email": user.email, "password": "WrongPass!Final"},
    )
    assert locked.status_code == 423
    assert locked.json()["error"]["code"] == "ACCOUNT_LOCKED"

    # Even valid password is blocked while locked
    still_locked = client.post(
        "/api/v1/auth/login",
        json={"email": user.email, "password": "ValidAnalystPass!99"},
    )
    assert still_locked.status_code == 423


def test_login_rate_limiting_returns_429(monkeypatch: pytest.MonkeyPatch) -> None:
    store = _InMemoryAuthStore()
    store.install(monkeypatch)
    client = _make_client(store)

    statuses = []
    for _ in range(11):
        r = client.post(
            "/api/v1/auth/login",
            json={"email": "nobody@threatnex.local", "password": "WrongPassword!1"},
        )
        statuses.append(r.status_code)

    assert statuses[:10] == [401] * 10
    assert statuses[10] == 429
