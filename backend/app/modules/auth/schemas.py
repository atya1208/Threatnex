from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator


def _normalize_email(value: str) -> str:
    cleaned = value.strip().lower()
    if not cleaned or "@" not in cleaned or " " in cleaned or len(cleaned) > 320:
        raise ValueError("Enter a valid email address.")
    local, _, domain = cleaned.partition("@")
    if not local or not domain or "." not in domain:
        raise ValueError("Enter a valid email address.")
    return cleaned


class BootstrapRequest(BaseModel):
    """One-time initial workspace administrator setup request."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    organization_name: str = Field(min_length=2, max_length=200)
    organization_slug: str = Field(min_length=2, max_length=120, pattern=r"^[a-z0-9][a-z0-9-]*$")
    display_name: str = Field(min_length=2, max_length=120)
    email: str = Field(min_length=5, max_length=320)
    password: str = Field(min_length=12, max_length=128)

    @field_validator("email")
    @classmethod
    def check_email(cls, value: str) -> str:
        return _normalize_email(value)

    @field_validator("organization_slug", mode="before")
    @classmethod
    def normalize_slug(cls, value: str) -> str:
        return value.strip().lower() if isinstance(value, str) else value


class LoginRequest(BaseModel):
    """Email + password login request."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    email: str = Field(min_length=5, max_length=320)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def check_email(cls, value: str) -> str:
        return _normalize_email(value)


class PublicUserResponse(BaseModel):
    """Safe user profile projection — NEVER includes password_hash or token hashes."""

    id: UUID
    email: str
    display_name: str | None
    role: str
    organization_id: UUID | None
    is_active: bool
    last_login_at: datetime | None


class AuthSessionResponse(BaseModel):
    """Authenticated session response including CSRF token for header-bound mutations."""

    authenticated: bool
    user: PublicUserResponse
    csrf_token: str


class AuthStatusResponse(BaseModel):
    """Startup status telling UI whether bootstrap, login, or active session applies."""

    configured: bool
    bootstrapped: bool
    authenticated: bool
    user: PublicUserResponse | None = None
    csrf_token: str | None = None
