from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

HandoverPeriod = Literal["shift", "daily", "weekly"]
HandoverStatus = Literal["draft", "signed_off"]


class CreateHandoverRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report_period: HandoverPeriod = "shift"
    shift_label: str = Field(min_length=3, max_length=120)
    summary: str = Field(min_length=10, max_length=8000)
    top_themes: list[str] = Field(default_factory=list, max_length=20)
    top_cves: list[str] = Field(default_factory=list, max_length=25)
    top_malware: list[str] = Field(default_factory=list, max_length=25)
    top_actors: list[str] = Field(default_factory=list, max_length=25)
    open_actions: list[str] = Field(default_factory=list, max_length=30)
    recommended_focus: list[str] = Field(default_factory=list, max_length=20)
    metrics_snapshot: dict[str, int] = Field(default_factory=dict)


class UpdateHandoverRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    shift_label: str | None = Field(default=None, min_length=3, max_length=120)
    summary: str | None = Field(default=None, min_length=10, max_length=8000)
    top_themes: list[str] | None = Field(default=None, max_length=20)
    top_cves: list[str] | None = Field(default=None, max_length=25)
    top_malware: list[str] | None = Field(default=None, max_length=25)
    top_actors: list[str] | None = Field(default=None, max_length=25)
    open_actions: list[str] | None = Field(default=None, max_length=30)
    recommended_focus: list[str] | None = Field(default=None, max_length=20)
    metrics_snapshot: dict[str, int] | None = None


class HandoverResponse(BaseModel):
    id: str
    organization_id: str
    handover_code: str
    report_period: HandoverPeriod
    shift_label: str
    summary: str
    top_themes: list[str]
    top_cves: list[str]
    top_malware: list[str]
    top_actors: list[str]
    open_actions: list[str]
    recommended_focus: list[str]
    metrics_snapshot: dict[str, int]
    carried_over_from_id: str | None = None
    geo_tier_summary: dict[str, int] = Field(default_factory=dict)
    status: HandoverStatus
    created_by_user_id: str | None
    signed_off_by_user_id: str | None
    signed_off_at: datetime | None
    created_at: datetime
    updated_at: datetime


class CarryoverHandoverRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report_period: HandoverPeriod = "shift"
    shift_label: str | None = Field(default=None, min_length=3, max_length=120)
    force_new: bool = False
