from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

RequirementType = Literal["pir", "rfi"]
RequirementPriority = Literal["critical", "high", "medium", "low"]
RequirementStatus = Literal["open", "in_progress", "answered", "closed"]
GeoTier = Literal["P1_INDIA", "P2_NEIGHBOURS", "P3_GLOBAL"]


def _clean_text(value: str, *, field_name: str, min_len: int, max_len: int) -> str:
    cleaned = value.strip()
    if len(cleaned) < min_len:
        raise ValueError(f"{field_name} must be at least {min_len} characters.")
    if len(cleaned) > max_len:
        raise ValueError(f"{field_name} cannot exceed {max_len} characters.")
    return cleaned


def _clean_optional(value: str | None, *, field_name: str, max_len: int) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if len(cleaned) > max_len:
        raise ValueError(f"{field_name} cannot exceed {max_len} characters.")
    return cleaned or None


class CreateRequirementRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    requirement_type: RequirementType = "pir"
    title: str
    question: str
    priority: RequirementPriority = "high"
    requester_name: str | None = None
    sector_focus: str | None = None
    geo_tier: GeoTier = "P3_GLOBAL"
    linked_hunt_case_id: UUID | None = None
    linked_report_id: UUID | None = None
    due_at: datetime | None = None

    @field_validator("title")
    @classmethod
    def check_title(cls, value: str) -> str:
        return _clean_text(value, field_name="title", min_len=3, max_len=240)

    @field_validator("question")
    @classmethod
    def check_question(cls, value: str) -> str:
        return _clean_text(value, field_name="question", min_len=5, max_len=4000)

    @field_validator("requester_name")
    @classmethod
    def check_requester(cls, value: str | None) -> str | None:
        return _clean_optional(value, field_name="requester_name", max_len=120)

    @field_validator("sector_focus")
    @classmethod
    def check_sector(cls, value: str | None) -> str | None:
        return _clean_optional(value, field_name="sector_focus", max_len=120)


class UpdateRequirementRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = None
    question: str | None = None
    priority: RequirementPriority | None = None
    status: RequirementStatus | None = None
    requester_name: str | None = None
    sector_focus: str | None = None
    answer_summary: str | None = None
    geo_tier: GeoTier | None = None
    linked_hunt_case_id: UUID | None = None
    linked_report_id: UUID | None = None
    due_at: datetime | None = None

    @field_validator("title")
    @classmethod
    def check_title(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _clean_text(value, field_name="title", min_len=3, max_len=240)

    @field_validator("question")
    @classmethod
    def check_question(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _clean_text(value, field_name="question", min_len=5, max_len=4000)

    @field_validator("requester_name")
    @classmethod
    def check_requester(cls, value: str | None) -> str | None:
        return _clean_optional(value, field_name="requester_name", max_len=120)

    @field_validator("sector_focus")
    @classmethod
    def check_sector(cls, value: str | None) -> str | None:
        return _clean_optional(value, field_name="sector_focus", max_len=120)

    @field_validator("answer_summary")
    @classmethod
    def check_answer(cls, value: str | None) -> str | None:
        return _clean_optional(value, field_name="answer_summary", max_len=8000)


class RequirementResponse(BaseModel):
    id: str
    organization_id: str
    requirement_code: str
    requirement_type: RequirementType
    title: str
    question: str
    priority: RequirementPriority
    status: RequirementStatus
    requester_name: str | None
    sector_focus: str | None
    answer_summary: str | None
    geo_tier: GeoTier = "P3_GLOBAL"
    linked_hunt_case_id: str | None = None
    linked_report_id: str | None = None
    due_at: datetime | None
    answered_at: datetime | None
    created_by_user_id: str | None
    created_at: datetime
    updated_at: datetime


class RequirementListResponse(BaseModel):
    items: list[RequirementResponse]
    total: int
    limit: int
    offset: int


class RequirementSummaryResponse(BaseModel):
    total: int = Field(ge=0)
    open: int = Field(ge=0)
    in_progress: int = Field(ge=0)
    answered: int = Field(ge=0)
    closed: int = Field(ge=0)
    pir_count: int = Field(ge=0)
    rfi_count: int = Field(ge=0)
    critical_open: int = Field(ge=0)
    p1_india_count: int = Field(default=0, ge=0)
    p2_neighbours_count: int = Field(default=0, ge=0)
    p3_global_count: int = Field(default=0, ge=0)
