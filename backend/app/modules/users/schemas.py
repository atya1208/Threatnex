from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

RoleLiteral = Literal["admin", "analyst", "viewer"]


def _normalize_email(value: str) -> str:
    cleaned = value.strip().lower()
    if not cleaned or "@" not in cleaned or " " in cleaned or len(cleaned) > 320:
        raise ValueError("Enter a valid email address.")
    local, _, domain = cleaned.partition("@")
    if not local or not domain or "." not in domain:
        raise ValueError("Enter a valid email address.")
    return cleaned


class OrgUserResponse(BaseModel):
    """Organization-scoped user record (never includes password_hash or token hashes)."""

    id: UUID
    email: str
    display_name: str | None
    role: RoleLiteral
    organization_id: UUID | None
    is_active: bool
    last_login_at: datetime | None
    created_at: datetime


class InviteUserRequest(BaseModel):
    """Admin request to add a new member to the caller's organization."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    display_name: str = Field(min_length=2, max_length=120)
    email: str = Field(min_length=5, max_length=320)
    role: RoleLiteral = "analyst"
    initial_password: str = Field(min_length=12, max_length=128)

    @field_validator("email")
    @classmethod
    def check_email(cls, value: str) -> str:
        return _normalize_email(value)


class ChangeRoleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: RoleLiteral


class ChangeStatusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    is_active: bool
