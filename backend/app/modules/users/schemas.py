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
    is_super_admin: bool = False
    custom_role_id: UUID | None = None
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


ModuleLiteral = Literal["collection", "analysis", "hunting", "reporting", "ai_assistant", "system"]
ActionLiteral = Literal[
    "view",
    "create",
    "edit",
    "delete",
    "approve",
    "export",
    "share",
    "manage_users",
    "manage_settings",
]
OverrideEffectLiteral = Literal["grant", "revoke"]
VisibilityLiteral = Literal["private", "shared_users", "shared_team", "org_wide"]


class RolePermissionCell(BaseModel):
    module_key: ModuleLiteral
    action_key: ActionLiteral
    allowed: bool


class CustomRoleResponse(BaseModel):
    id: UUID
    role_key: str
    display_name: str
    rank: int
    is_system_starter: bool
    is_active: bool
    permissions: list[RolePermissionCell] = Field(default_factory=list)


class CreateCustomRoleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role_key: str = Field(min_length=2, max_length=64)
    display_name: str = Field(min_length=2, max_length=120)
    rank: int = Field(default=30, ge=1, le=99)


class UpdateRolePermissionsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    permissions: list[RolePermissionCell] = Field(min_length=1)


class AssignCustomRoleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    custom_role_id: UUID | None = None


class PermissionOverrideRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    module_key: ModuleLiteral
    action_key: ActionLiteral
    effect: OverrideEffectLiteral
    reason: str | None = Field(default=None, max_length=500)
    expires_at: datetime | None = None


class PermissionOverrideResponse(BaseModel):
    id: UUID
    user_id: UUID
    module_key: str
    action_key: str
    effect: OverrideEffectLiteral
    reason: str | None
    expires_at: datetime | None
    created_at: datetime


class EffectivePermissionsResponse(BaseModel):
    user_id: UUID
    is_super_admin: bool
    custom_role_id: UUID | None
    effective: dict[str, list[str]]
    overrides: list[PermissionOverrideResponse]


class CreateTeamRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=500)


class TeamMemberResponse(BaseModel):
    id: UUID
    team_id: UUID
    user_id: UUID
    team_role: Literal["lead", "member"]


class TeamResponse(BaseModel):
    id: UUID
    name: str
    description: str | None
    members: list[TeamMemberResponse] = Field(default_factory=list)


class AddTeamMemberRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: UUID
    team_role: Literal["lead", "member"] = "member"


class RecordVisibilityRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entity_type: Literal["hunt_case", "threat_report"]
    entity_id: UUID
    visibility: VisibilityLiteral
    shared_with_user_id: UUID | None = None
    shared_with_team_id: UUID | None = None
    access_level: Literal["view", "edit"] = "view"
