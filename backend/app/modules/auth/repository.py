from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.db.models import Organization, User, UserSession, WorkspaceState
from app.db.rls import set_tenant_context


def get_workspace_state(session: Session, *, for_update: bool = False) -> WorkspaceState | None:
    """Fetch singleton workspace bootstrap state row (optionally locked FOR UPDATE)."""
    stmt = select(WorkspaceState).where(WorkspaceState.id == 1)
    if for_update:
        stmt = stmt.with_for_update()
    return session.execute(stmt).scalar_one_or_none()


def get_or_create_workspace_state(session: Session, *, for_update: bool = False) -> WorkspaceState:
    """Return singleton row id=1, creating it safely if absent."""
    state = get_workspace_state(session, for_update=for_update)
    if state is None:
        state = WorkspaceState(id=1, bootstrapped=False)
        session.add(state)
        session.flush()
    return state


def get_user_by_email_for_login(session: Session, normalized_email: str) -> User | None:
    """Narrow, fail-closed auth lookup by normalized email (returns None if inactive/missing)."""
    stmt = (
        select(User)
        .where(User.email == normalized_email.strip().lower())
        .where(User.is_active.is_(True))
    )
    return session.execute(stmt).scalar_one_or_none()


def get_user_by_id_active(session: Session, user_id: UUID) -> User | None:
    """Fetch an active user by UUID (fail-closed)."""
    stmt = select(User).where(User.id == user_id).where(User.is_active.is_(True))
    return session.execute(stmt).scalar_one_or_none()


def get_active_session_by_token_hash(
    session: Session,
    token_hash: str,
    *,
    now: datetime,
) -> tuple[UserSession, User] | None:
    """Return (session, user) only when unrevoked, unexpired, and user is active."""
    stmt = (
        select(UserSession, User)
        .join(User, User.id == UserSession.user_id)
        .where(UserSession.token_hash == token_hash)
        .where(UserSession.revoked_at.is_(None))
        .where(UserSession.expires_at > now)
        .where(User.is_active.is_(True))
    )
    row = session.execute(stmt).first()
    if row is None:
        return None
    return row[0], row[1]


def create_bootstrap_workspace(
    session: Session,
    *,
    organization_name: str,
    organization_slug: str,
    display_name: str,
    email: str,
    password_hash: str,
    bootstrapped_at: datetime,
) -> tuple[Organization, User]:
    """Create initial organization and administrator user inside current transaction."""
    org = Organization(name=organization_name.strip(), slug=organization_slug.strip().lower())
    session.add(org)
    session.flush()

    # Bind RLS tenant context to the new org before inserting admin user & session.
    set_tenant_context(session, org.id)

    user = User(
        organization_id=org.id,
        email=email.strip().lower(),
        display_name=display_name.strip(),
        role="admin",
        password_hash=password_hash,
        is_active=True,
        failed_login_attempts=0,
    )
    session.add(user)
    session.flush()

    state = get_or_create_workspace_state(session, for_update=True)
    state.bootstrapped = True
    state.bootstrapped_at = bootstrapped_at
    state.default_organization_id = org.id
    session.flush()
    return org, user


def create_user_session(
    session: Session,
    *,
    user_id: UUID,
    organization_id: UUID | None,
    token_hash: str,
    csrf_token_hash: str,
    expires_at: datetime,
    user_agent: str | None,
) -> UserSession:
    """Persist a new server-side session using SHA-256 token digests only."""
    record = UserSession(
        user_id=user_id,
        organization_id=organization_id,
        token_hash=token_hash,
        csrf_token_hash=csrf_token_hash,
        expires_at=expires_at,
        user_agent=user_agent[:256] if user_agent else None,
    )
    session.add(record)
    session.flush()
    return record


def revoke_session(session: Session, session_record: UserSession, *, revoked_at: datetime) -> None:
    """Mark a single session revoked."""
    session_record.revoked_at = revoked_at
    session.flush()


def revoke_all_user_sessions(session: Session, user_id: UUID, *, revoked_at: datetime) -> int:
    """Revoke every active session belonging to `user_id`."""
    stmt = (
        update(UserSession)
        .where(UserSession.user_id == user_id)
        .where(UserSession.revoked_at.is_(None))
        .values(revoked_at=revoked_at)
    )
    result = session.execute(stmt)
    return int(result.rowcount or 0)


def record_failed_login(
    session: Session,
    user: User,
    *,
    max_attempts: int,
    locked_until: datetime,
) -> None:
    """Increment consecutive failed login counter and lock account at threshold."""
    user.failed_login_attempts = int(user.failed_login_attempts or 0) + 1
    if user.failed_login_attempts >= max_attempts:
        user.locked_until = locked_until
    session.flush()


def record_successful_login(
    session: Session,
    user: User,
    *,
    login_at: datetime,
    new_password_hash: str | None = None,
) -> None:
    """Clear lockout state, update last_login_at, and optionally upgrade Argon2id hash."""
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = login_at
    if new_password_hash is not None:
        user.password_hash = new_password_hash
    session.flush()
