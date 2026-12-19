"""M08 — Activity Audit Log (read-only, tenant-scoped, redacted metadata)."""

from app.modules.audit.router import router

__all__ = ["router"]
