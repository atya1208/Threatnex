from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.logging import redact_sensitive
from app.db.models import AuditLog
from app.db.rls import set_tenant_context


class AuditQueryError(ValueError):
    """Raised on invalid audit log filter combinations."""


def query_audit_logs(
    db: Session,
    *,
    organization_id: UUID,
    actor_user_id: UUID,
    action: str | None = None,
    filter_actor_user_id: UUID | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    limit: int = 25,
    offset: int = 0,
) -> tuple[list[tuple[AuditLog, dict[str, object]]], int]:
    """Query tenant-scoped audit logs (append-only, read-only, secret-redacted)."""
    if date_from is not None and date_to is not None and date_from > date_to:
        raise AuditQueryError("date_from must be earlier than or equal to date_to.")

    # Fail-closed RLS context + explicit organization_id filter (defense-in-depth).
    # Note: production/runtime DB traffic must use a NOBYPASSRLS role.
    set_tenant_context(db, organization_id, actor_user_id=actor_user_id)

    filters = [AuditLog.organization_id == organization_id]
    if action and action.strip():
        filters.append(AuditLog.action == action.strip())
    if filter_actor_user_id is not None:
        filters.append(AuditLog.actor_user_id == filter_actor_user_id)
    if target_type and target_type.strip():
        filters.append(AuditLog.target_type == target_type.strip())
    if target_id and target_id.strip():
        filters.append(AuditLog.target_id == target_id.strip())
    if date_from is not None:
        filters.append(AuditLog.created_at >= date_from)
    if date_to is not None:
        filters.append(AuditLog.created_at <= date_to)

    count_stmt = select(func.count(AuditLog.id)).where(*filters)
    total = int(db.execute(count_stmt).scalar_one() or 0)

    items_stmt = (
        select(AuditLog)
        .where(*filters)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(limit)
        .offset(offset)
    )
    rows = list(db.execute(items_stmt).scalars().all())
    redacted_rows: list[tuple[AuditLog, dict[str, object]]] = []
    for row in rows:
        safe = redact_sensitive(row.details or {})
        redacted_rows.append((row, safe if isinstance(safe, dict) else {}))
    return redacted_rows, total
