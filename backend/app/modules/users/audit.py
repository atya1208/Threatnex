from __future__ import annotations

from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.core.logging import redact_sensitive
from app.db.models import AuditLog


def record_audit_event(
    db: Session,
    *,
    organization_id: UUID | None,
    actor_user_id: UUID | None,
    action: str,
    target_type: str,
    target_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Append a secret-redacted audit log entry inside the current transaction."""
    safe_details = redact_sensitive(details or {})
    entry = AuditLog(
        organization_id=organization_id,
        actor_user_id=actor_user_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        details=safe_details if isinstance(safe_details, dict) else {},
    )
    db.add(entry)
    db.flush()
    return entry
