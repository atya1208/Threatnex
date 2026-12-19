from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from app.db.models import User, UserSession
from app.db.rls import auth_lookup_scope, set_tenant_context
from app.modules.auth import repository
from app.modules.security.crypto import (
    generate_csrf_token,
    generate_session_token,
    hash_password,
    hash_token_sha256,
    needs_rehash,
    verify_csrf_token,
    verify_password,
)

MAX_FAILED_LOGIN_ATTEMPTS = 5
LOCKOUT_DURATION = timedelta(minutes=15)
SESSION_TTL = timedelta(hours=12)

# Precomputed Argon2id dummy hash mitigates username-enumeration timing differences.
_DUMMY_PASSWORD_HASH = hash_password("threatnex-dummy-timing-guard-value-never-matches")


class AuthError(Exception):
    """Base error for auth domain failures with safe HTTP metadata."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


@dataclass(frozen=True)
class IssuedSession:
    """Fresh session credentials returned strictly to the auth HTTP router."""

    user: User
    session: UserSession
    raw_session_token: str
    raw_csrf_token: str


def _utcnow() -> datetime:
    return datetime.now(UTC)


def bootstrap_workspace(
    db: Session,
    *,
    organization_name: str,
    organization_slug: str,
    display_name: str,
    email: str,
    password: str,
    user_agent: str | None = None,
) -> IssuedSession:
    """Perform one-time initial admin + org setup and issue an authenticated session."""
    state = repository.get_workspace_state(db, for_update=True)
    if state is not None and state.bootstrapped:
        raise AuthError(409, "ALREADY_BOOTSTRAPPED", "Workspace is already initialized.")

    now = _utcnow()
    pw_hash = hash_password(password)
    org, user = repository.create_bootstrap_workspace(
        db,
        organization_name=organization_name,
        organization_slug=organization_slug,
        display_name=display_name,
        email=email,
        password_hash=pw_hash,
        bootstrapped_at=now,
    )
    raw_session = generate_session_token()
    raw_csrf = generate_csrf_token()
    sess = repository.create_user_session(
        db,
        user_id=user.id,
        organization_id=org.id,
        token_hash=hash_token_sha256(raw_session),
        csrf_token_hash=hash_token_sha256(raw_csrf),
        expires_at=now + SESSION_TTL,
        user_agent=user_agent,
    )
    db.commit()
    return IssuedSession(
        user=user,
        session=sess,
        raw_session_token=raw_session,
        raw_csrf_token=raw_csrf,
    )


def authenticate_user(
    db: Session,
    *,
    email: str,
    password: str,
    user_agent: str | None = None,
) -> IssuedSession:
    """Authenticate an active user with Argon2id, lockout (423), and SHA-256 session storage."""
    now = _utcnow()
    with auth_lookup_scope(db):
        user = repository.get_user_by_email_for_login(db, email)
    if user is None or not user.password_hash:
        verify_password(password, _DUMMY_PASSWORD_HASH)
        raise AuthError(401, "INVALID_CREDENTIALS", "Invalid email or password.")

    # Bind transaction-local tenant RLS context before any user/session mutation.
    if user.organization_id is None:
        raise AuthError(403, "TENANT_REQUIRED", "Account is not assigned to an organization.")
    set_tenant_context(db, user.organization_id, actor_user_id=user.id)

    if user.locked_until is not None:
        locked_until = user.locked_until
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=UTC)
        if locked_until > now:
            raise AuthError(
                423,
                "ACCOUNT_LOCKED",
                "Account is temporarily locked due to repeated failed sign-in attempts.",
            )

    if not verify_password(password, user.password_hash):
        repository.record_failed_login(
            db,
            user,
            max_attempts=MAX_FAILED_LOGIN_ATTEMPTS,
            locked_until=now + LOCKOUT_DURATION,
        )
        db.commit()
        if user.locked_until is not None and user.locked_until > now:
            raise AuthError(
                423,
                "ACCOUNT_LOCKED",
                "Account is temporarily locked due to repeated failed sign-in attempts.",
            )
        raise AuthError(401, "INVALID_CREDENTIALS", "Invalid email or password.")

    upgraded_hash = hash_password(password) if needs_rehash(user.password_hash) else None
    repository.record_successful_login(
        db,
        user,
        login_at=now,
        new_password_hash=upgraded_hash,
    )
    raw_session = generate_session_token()
    raw_csrf = generate_csrf_token()
    sess = repository.create_user_session(
        db,
        user_id=user.id,
        organization_id=user.organization_id,
        token_hash=hash_token_sha256(raw_session),
        csrf_token_hash=hash_token_sha256(raw_csrf),
        expires_at=now + SESSION_TTL,
        user_agent=user_agent,
    )
    db.commit()
    return IssuedSession(
        user=user,
        session=sess,
        raw_session_token=raw_session,
        raw_csrf_token=raw_csrf,
    )


def resolve_active_session(
    db: Session,
    raw_session_token: str | None,
) -> tuple[UserSession, User] | None:
    """Resolve an opaque session token to an active (UserSession, User) or None (fail-closed)."""
    if not raw_session_token:
        return None
    token_hash = hash_token_sha256(raw_session_token)
    with auth_lookup_scope(db):
        resolved = repository.get_active_session_by_token_hash(db, token_hash, now=_utcnow())
    if resolved is None:
        return None
    sess, user = resolved
    if user.organization_id is not None:
        set_tenant_context(db, user.organization_id, actor_user_id=user.id)
    return sess, user


def verify_session_csrf(session_record: UserSession, provided_csrf_token: str | None) -> bool:
    """Validate provided X-CSRF-Token against the session's bound SHA-256 CSRF hash."""
    if not provided_csrf_token:
        return False
    provided_hash = hash_token_sha256(provided_csrf_token)
    return verify_csrf_token(session_record.csrf_token_hash, provided_hash)


def logout_session(db: Session, session_record: UserSession) -> None:
    """Revoke the current server-side session."""
    repository.revoke_session(db, session_record, revoked_at=_utcnow())
    db.commit()
