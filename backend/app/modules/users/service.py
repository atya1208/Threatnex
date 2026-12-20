from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import User
from app.db.rls import set_tenant_context
from app.modules.auth.repository import revoke_all_user_sessions
from app.modules.security.crypto import hash_password
from app.modules.users.audit import record_audit_event

ROLE_RANK: dict[str, int] = {"viewer": 1, "analyst": 2, "admin": 3}


class UserMgmtError(Exception):
    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _lock_active_admin_ids(db: Session, org_id: UUID) -> list[UUID]:
    """Concurrency-safe row-level lock over active org admins (deterministic order)."""
    stmt = (
        select(User.id)
        .where(User.organization_id == org_id)
        .where(User.role == "admin")
        .where(User.is_active.is_(True))
        .order_by(User.id)
        .with_for_update()
    )
    return list(db.execute(stmt).scalars().all())


def _get_org_user_for_update(db: Session, org_id: UUID, target_user_id: UUID) -> User | None:
    stmt = (
        select(User)
        .where(User.id == target_user_id)
        .where(User.organization_id == org_id)
        .with_for_update()
    )
    return db.execute(stmt).scalar_one_or_none()


def list_org_users(db: Session, org_id: UUID, *, actor_user_id: UUID) -> list[User]:
    """Return users strictly scoped to the caller's organization (RLS + WHERE)."""
    set_tenant_context(db, org_id, actor_user_id=actor_user_id)
    stmt = select(User).where(User.organization_id == org_id).order_by(User.created_at, User.email)
    return list(db.execute(stmt).scalars().all())


def invite_org_user(
    db: Session,
    *,
    actor: User,
    display_name: str,
    email: str,
    role: str,
    initial_password: str,
) -> User:
    if actor.organization_id is None:
        raise UserMgmtError(403, "TENANT_REQUIRED", "Organization context required.")
    org_id = actor.organization_id
    set_tenant_context(db, org_id, actor_user_id=actor.id)

    normalized = email.strip().lower()
    existing = db.execute(select(User.id).where(User.email == normalized)).scalar_one_or_none()
    if existing is not None:
        raise UserMgmtError(409, "EMAIL_EXISTS", "A user with this email already exists.")

    user = User(
        organization_id=org_id,
        email=normalized,
        display_name=display_name.strip(),
        role=role,
        password_hash=hash_password(initial_password),
        is_active=True,
        failed_login_attempts=0,
    )
    db.add(user)
    db.flush()

    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor.id,
        action="user.invited",
        target_type="user",
        target_id=str(user.id),
        details={"email": user.email, "role": user.role},
    )
    db.commit()
    return user


def change_user_role(
    db: Session,
    *,
    actor: User,
    target_user_id: UUID,
    new_role: str,
) -> tuple[User, int]:
    """Update member role with FOR UPDATE last-admin guard & instant session revocation."""
    if actor.organization_id is None:
        raise UserMgmtError(403, "TENANT_REQUIRED", "Organization context required.")
    org_id = actor.organization_id
    set_tenant_context(db, org_id, actor_user_id=actor.id)

    admin_ids = _lock_active_admin_ids(db, org_id)
    target = _get_org_user_for_update(db, org_id, target_user_id)
    if target is None:
        raise UserMgmtError(404, "USER_NOT_FOUND", "Organization member not found.")

    old_role = target.role
    if old_role == new_role:
        return target, 0

    if old_role == "admin" and target.is_active and new_role != "admin" and len(admin_ids) <= 1:
        raise UserMgmtError(
            409,
            "LAST_ADMIN_PROTECTED",
            "Cannot demote the last active administrator in this organization.",
        )

    target.role = new_role
    revoked_count = 0
    if ROLE_RANK.get(new_role, 0) < ROLE_RANK.get(old_role, 0):
        revoked_count = revoke_all_user_sessions(db, target.id, revoked_at=_utcnow())

    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor.id,
        action="user.role_changed",
        target_type="user",
        target_id=str(target.id),
        details={
            "old_role": old_role,
            "new_role": new_role,
            "sessions_revoked": revoked_count,
        },
    )
    db.commit()
    return target, revoked_count


def change_user_status(
    db: Session,
    *,
    actor: User,
    target_user_id: UUID,
    is_active: bool,
) -> tuple[User, int]:
    """Activate/deactivate member with FOR UPDATE last-admin guard & session revocation."""
    if actor.organization_id is None:
        raise UserMgmtError(403, "TENANT_REQUIRED", "Organization context required.")
    org_id = actor.organization_id
    set_tenant_context(db, org_id, actor_user_id=actor.id)

    admin_ids = _lock_active_admin_ids(db, org_id)
    target = _get_org_user_for_update(db, org_id, target_user_id)
    if target is None:
        raise UserMgmtError(404, "USER_NOT_FOUND", "Organization member not found.")

    if target.is_active == is_active:
        return target, 0

    if not is_active and target.role == "admin" and target.is_active and len(admin_ids) <= 1:
        raise UserMgmtError(
            409,
            "LAST_ADMIN_PROTECTED",
            "Cannot deactivate the last active administrator in this organization.",
        )

    target.is_active = is_active
    revoked_count = 0
    if not is_active:
        revoked_count = revoke_all_user_sessions(db, target.id, revoked_at=_utcnow())

    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor.id,
        action="user.activated" if is_active else "user.deactivated",
        target_type="user",
        target_id=str(target.id),
        details={"is_active": is_active, "sessions_revoked": revoked_count},
    )
    db.commit()
    return target, revoked_count
