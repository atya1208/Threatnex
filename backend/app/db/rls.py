from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.orm import Session

TENANT_ORG_GUC = "app.current_org_id"
ACTOR_USER_GUC = "app.current_user_id"
ACTOR_ROLE_GUC = "app.current_user_role"
AUTH_LOOKUP_GUC = "app.auth_lookup_mode"


def _set_local(session: Session, name: str, value: str) -> None:
    """Apply a transaction-local PostgreSQL GUC via parameterized set_config(..., true)."""
    session.execute(
        text("SELECT set_config(:guc_name, :guc_value, true)"),
        {"guc_name": name, "guc_value": value},
    )


def set_tenant_context(
    session: Session,
    organization_id: UUID | str,
    *,
    actor_user_id: UUID | str | None = None,
    actor_role: str | None = None,
) -> None:
    """Bind the current DB transaction to a validated organization UUID (fail-closed RLS)."""
    org_uuid = str(UUID(str(organization_id)))
    _set_local(session, TENANT_ORG_GUC, org_uuid)
    if actor_user_id is not None:
        _set_local(session, ACTOR_USER_GUC, str(UUID(str(actor_user_id))))
    else:
        _set_local(session, ACTOR_USER_GUC, "")
    _set_local(session, ACTOR_ROLE_GUC, (actor_role or "").strip().lower())


def clear_tenant_context(session: Session) -> None:
    """Clear transaction-local tenant/actor context back to fail-closed empty values."""
    _set_local(session, TENANT_ORG_GUC, "")
    _set_local(session, ACTOR_USER_GUC, "")
    _set_local(session, ACTOR_ROLE_GUC, "")
    _set_local(session, AUTH_LOOKUP_GUC, "0")


def enable_auth_lookup_mode(session: Session) -> None:
    """Enable narrow READ-ONLY (FOR SELECT) auth/session lookup policy for this transaction."""
    _set_local(session, AUTH_LOOKUP_GUC, "1")


def disable_auth_lookup_mode(session: Session) -> None:
    """Disable narrow auth/session lookup mode for this transaction."""
    _set_local(session, AUTH_LOOKUP_GUC, "0")


@contextmanager
def tenant_context_scope(
    session: Session,
    organization_id: UUID | str,
    *,
    actor_user_id: UUID | str | None = None,
) -> Iterator[None]:
    """Context manager setting validated tenant RLS context and clearing on exit."""
    set_tenant_context(session, organization_id, actor_user_id=actor_user_id)
    try:
        yield
    finally:
        clear_tenant_context(session)


@contextmanager
def auth_lookup_scope(session: Session) -> Iterator[None]:
    """Context manager enabling narrow FOR SELECT auth/session lookup only."""
    enable_auth_lookup_mode(session)
    try:
        yield
    finally:
        disable_auth_lookup_mode(session)
