from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.modules.security.ssrf import SSRFBlockedError, validate_outbound_url

SourceType = Literal["rss", "atom", "json_api", "advisory_feed", "manual"]
SourceCategory = Literal["cert_advisory", "news", "vulnerability", "threat_research", "ioc_feed"]
SourceStatus = Literal["never_fetched", "ok", "error", "rate_limited"]
ReliabilityTier = Literal[
    "A_completely_reliable",
    "B_usually_reliable",
    "C_fairly_reliable",
    "D_not_usually_reliable",
    "E_unreliable",
    "F_cannot_be_judged",
]
SourceScope = Literal["org", "shared"]


def _check_non_blank(value: str, *, field_name: str, max_length: int) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} cannot be blank.")
    if len(cleaned) > max_length:
        raise ValueError(f"{field_name} cannot exceed {max_length} characters.")
    return cleaned


def _check_ssrf_safe_url(value: str) -> str:
    cleaned = _check_non_blank(value, field_name="url", max_length=2048)
    try:
        validated = validate_outbound_url(cleaned, resolve_dns=False)
    except SSRFBlockedError as exc:
        raise ValueError(f"URL rejected by SSRF guard: {exc}") from None
    return validated.url


class CreateSourceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    url: str
    source_type: SourceType
    category: SourceCategory
    region: str = "global"
    is_enabled: bool = True
    poll_interval_minutes: int = Field(default=60, ge=15, le=10080)
    reliability_tier: ReliabilityTier = "F_cannot_be_judged"
    reliability_notes: str | None = None
    scope: SourceScope = "org"

    @field_validator("name")
    @classmethod
    def check_name(cls, value: str) -> str:
        return _check_non_blank(value, field_name="name", max_length=160)

    @field_validator("url")
    @classmethod
    def check_url(cls, value: str) -> str:
        return _check_ssrf_safe_url(value)

    @field_validator("region")
    @classmethod
    def check_region(cls, value: str) -> str:
        return _check_non_blank(value, field_name="region", max_length=64).lower()

    @field_validator("reliability_notes")
    @classmethod
    def check_notes(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if len(cleaned) > 2000:
            raise ValueError("reliability_notes cannot exceed 2000 characters.")
        return cleaned or None


class UpdateSourceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = None
    url: str | None = None
    source_type: SourceType | None = None
    category: SourceCategory | None = None
    region: str | None = None
    is_enabled: bool | None = None
    poll_interval_minutes: int | None = Field(default=None, ge=15, le=10080)
    reliability_tier: ReliabilityTier | None = None
    reliability_notes: str | None = None

    @field_validator("name")
    @classmethod
    def check_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _check_non_blank(value, field_name="name", max_length=160)

    @field_validator("url")
    @classmethod
    def check_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _check_ssrf_safe_url(value)

    @field_validator("region")
    @classmethod
    def check_region(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _check_non_blank(value, field_name="region", max_length=64).lower()

    @field_validator("reliability_notes")
    @classmethod
    def check_notes(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if len(cleaned) > 2000:
            raise ValueError("reliability_notes cannot exceed 2000 characters.")
        return cleaned or None


class SourceResponse(BaseModel):
    id: str
    organization_id: str | None
    scope: SourceScope
    name: str
    url: str
    source_type: SourceType
    category: SourceCategory
    region: str
    is_enabled: bool
    poll_interval_minutes: int
    reliability_tier: ReliabilityTier
    reliability_notes: str | None
    last_fetched_at: str | None
    last_status: SourceStatus
    last_error: str | None
    consecutive_failures: int = 0
    next_retry_at: str | None = None
    is_backing_off: bool = False
    adapter_key: str | None = None
    auth_mode: str = "none"
    secret_env_var_name: str | None = None
    terms_url: str | None = None
    attribution_notice: str | None = None
    quota_per_minute: int | None = None
    quota_per_day: int | None = None
    privacy_classification: str = "public_feed"
    last_health_status: str = "unknown"
    last_health_checked_at: str | None = None
    created_by_user_id: str | None
    created_at: str
    updated_at: str


class SourceListResponse(BaseModel):
    items: list[SourceResponse]
    total: int
    limit: int
    offset: int


class SeedPresetsResponse(BaseModel):
    created: int
    skipped_existing: int
    total_presets: int


class SchedulerHealthResponse(BaseModel):
    total_active_sources: int = 0
    backing_off_count: int = 0
    max_consecutive_failures: int = 0
    next_earliest_retry_at: str | None = None
