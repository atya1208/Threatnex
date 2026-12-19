from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel


class AuditLogEntryResponse(BaseModel):
    """Read-only, secret-redacted audit log event."""

    id: UUID
    organization_id: UUID | None
    actor_user_id: UUID | None
    action: str
    target_type: str
    target_id: str | None
    details: dict[str, Any]
    created_at: datetime


class AuditLogPageResponse(BaseModel):
    """Paginated org-scoped audit log response."""

    items: list[AuditLogEntryResponse]
    total: int
    limit: int
    offset: int
    has_more: bool
