"""M04 — User & Role Management (RBAC, Last-Admin guard, session revocation, audit hooks)."""

from app.modules.users.router import router

__all__ = ["router"]
