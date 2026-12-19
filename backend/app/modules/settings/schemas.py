from __future__ import annotations

from typing import Literal
from zoneinfo import available_timezones

from pydantic import BaseModel, ConfigDict, field_validator

ThemeLiteral = Literal["dark", "light"]
DensityLiteral = Literal["default", "compact"]
BackgroundEffectLiteral = Literal["none", "snow"]
ReducedMotionLiteral = Literal["system", "reduce", "allow"]

_KNOWN_TIMEZONES: frozenset[str] = frozenset(available_timezones()) | {"UTC"}


class UserSettingsResponse(BaseModel):
    theme: ThemeLiteral = "dark"
    timezone: str = "UTC"
    density: DensityLiteral = "default"
    auto_defang_iocs: bool = True
    ai_assistant_enabled: bool = False
    background_effect: BackgroundEffectLiteral = "none"
    reduced_motion_override: ReducedMotionLiteral = "system"


class UpdateUserSettingsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    theme: ThemeLiteral | None = None
    timezone: str | None = None
    density: DensityLiteral | None = None
    auto_defang_iocs: bool | None = None
    ai_assistant_enabled: bool | None = None
    background_effect: BackgroundEffectLiteral | None = None
    reduced_motion_override: ReducedMotionLiteral | None = None

    @field_validator("timezone")
    @classmethod
    def validate_timezone(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned or len(cleaned) > 64 or cleaned not in _KNOWN_TIMEZONES:
            raise ValueError("Timezone must be a valid IANA timezone identifier (e.g., UTC).")
        return cleaned
