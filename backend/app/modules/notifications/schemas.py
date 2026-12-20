from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.modules.enrichment.adapter_base import validate_secret_env_var_name

EventType = Literal[
    "critical_certin",
    "kev_vuln",
    "high_risk_ioc",
    "failing_source",
    "ai_draft_pending",
    "stix_poll_error",
    "correlation_confirmed",
]
Severity = Literal["info", "low", "medium", "high", "critical"]
Channel = Literal["in_app", "webhook_env"]


class NotificationRuleCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    event_type: EventType
    min_severity: Severity = "high"
    channel: Channel = "in_app"
    webhook_url: str | None = Field(default=None, max_length=500)
    secret_env_var_name: str | None = Field(default=None, max_length=128)
    is_enabled: bool = True

    @field_validator("name")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("name cannot be blank.")
        return cleaned

    @field_validator("secret_env_var_name")
    @classmethod
    def _check_env_var(cls, value: str | None) -> str | None:
        return validate_secret_env_var_name(value)


class NotificationRuleUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=120)
    min_severity: Severity | None = None
    channel: Channel | None = None
    webhook_url: str | None = Field(default=None, max_length=500)
    secret_env_var_name: str | None = Field(default=None, max_length=128)
    is_enabled: bool | None = None

    @field_validator("secret_env_var_name")
    @classmethod
    def _check_env_var(cls, value: str | None) -> str | None:
        return validate_secret_env_var_name(value)


class NotificationRuleResponse(BaseModel):
    id: UUID
    name: str
    event_type: EventType
    min_severity: Severity
    channel: Channel
    webhook_url: str | None
    secret_env_var_name: str | None
    secret_configured: bool
    is_enabled: bool
    created_at: datetime
    updated_at: datetime


class NotificationResponse(BaseModel):
    id: UUID
    rule_id: UUID | None
    event_type: str
    severity: Severity
    title: str
    message: str
    entity_type: str | None
    entity_id: str | None
    delivery_status: str
    read_at: datetime | None
    created_at: datetime


class EvaluateResponse(BaseModel):
    rules_evaluated: int
    notifications_created: int
    webhooks_sent: int
    webhooks_failed: int
