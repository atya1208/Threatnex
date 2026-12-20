from __future__ import annotations

from typing import Literal
from zoneinfo import available_timezones

from pydantic import BaseModel, ConfigDict, Field, field_validator

ThemeLiteral = Literal["dark", "light"]
DensityLiteral = Literal["default", "compact"]
BackgroundEffectLiteral = Literal["none", "snow"]
ReducedMotionLiteral = Literal["system", "reduce", "allow"]

_KNOWN_TIMEZONES: frozenset[str] = frozenset(available_timezones()) | {"UTC"}


def normalize_interest_slugs(values: list[str] | None) -> list[str] | None:
    if values is None:
        return None
    if len(values) > 20:
        raise ValueError("At most 20 interest items are allowed.")
    out: list[str] = []
    seen: set[str] = set()
    for raw in values:
        slug = raw.strip().lower()
        if not slug:
            continue
        if len(slug) > 48:
            raise ValueError("Each interest slug must be at most 48 characters.")
        if slug not in seen:
            seen.add(slug)
            out.append(slug)
    return out


class UserSettingsResponse(BaseModel):
    theme: ThemeLiteral = "dark"
    timezone: str = "UTC"
    density: DensityLiteral = "default"
    auto_defang_iocs: bool = True
    ai_assistant_enabled: bool = False
    background_effect: BackgroundEffectLiteral = "none"
    reduced_motion_override: ReducedMotionLiteral = "system"
    preferred_sectors: list[str] = Field(default_factory=list)
    preferred_regions: list[str] = Field(default_factory=list)


class UpdateUserSettingsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    theme: ThemeLiteral | None = None
    timezone: str | None = None
    density: DensityLiteral | None = None
    auto_defang_iocs: bool | None = None
    ai_assistant_enabled: bool | None = None
    background_effect: BackgroundEffectLiteral | None = None
    reduced_motion_override: ReducedMotionLiteral | None = None
    preferred_sectors: list[str] | None = None
    preferred_regions: list[str] | None = None

    @field_validator("timezone")
    @classmethod
    def validate_timezone(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned or len(cleaned) > 64 or cleaned not in _KNOWN_TIMEZONES:
            raise ValueError("Timezone must be a valid IANA timezone identifier (e.g., UTC).")
        return cleaned

    @field_validator("preferred_sectors", "preferred_regions")
    @classmethod
    def validate_interests(cls, value: list[str] | None) -> list[str] | None:
        return normalize_interest_slugs(value)
