"""M03 — Authentication module (Argon2id, server-side SHA-256 sessions, CSRF, lockout)."""

from app.modules.auth.router import router

__all__ = ["router"]
