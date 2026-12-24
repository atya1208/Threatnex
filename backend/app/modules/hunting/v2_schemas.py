from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

QueuePriority = Literal["critical", "high", "medium", "low"]
QueueStatus = Literal["queued", "claimed", "promoted", "dismissed"]
SearchPlatform = Literal["siem", "edr", "proxy", "firewall", "dns", "email", "ndr", "other"]
DecisionVerdict = Literal["malicious", "suspicious", "benign", "inconclusive"]
DecisionConfidence = Literal["high", "medium", "low"]


class CreateQueueItemRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=3, max_length=240)
    artifact_type: str = Field(min_length=2, max_length=32)
    artifact_value: str = Field(min_length=2, max_length=255)
    source_ref: str | None = Field(default=None, max_length=160)
    priority: QueuePriority = "high"
    hypothesis: str | None = Field(default=None, max_length=4000)

    @field_validator("artifact_type")
    @classmethod
    def norm_type(cls, value: str) -> str:
        return value.strip().lower()


class UpdateQueueItemRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    priority: QueuePriority | None = None
    status: QueueStatus | None = None
    hypothesis: str | None = Field(default=None, max_length=4000)


class QueueItemResponse(BaseModel):
    id: str
    organization_id: str
    queue_code: str
    title: str
    artifact_type: str
    artifact_value: str
    source_ref: str | None
    priority: QueuePriority
    status: QueueStatus
    hypothesis: str | None
    promoted_case_id: str | None
    assigned_to_user_id: str | None
    created_by_user_id: str | None
    created_at: datetime
    updated_at: datetime


class PromoteQueueResponse(BaseModel):
    queue_item: QueueItemResponse
    hunt_case_id: str
    hunt_case_code: str


class CreateInternalSearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    platform: SearchPlatform
    query_text: str = Field(min_length=3, max_length=8000)
    time_window: str | None = Field(default=None, max_length=64)
    hit_count: int = Field(default=0, ge=0, le=10_000_000)
    finding_summary: str | None = Field(default=None, max_length=4000)


class InternalSearchResponse(BaseModel):
    id: str
    organization_id: str
    hunt_case_id: str
    platform: SearchPlatform
    query_text: str
    time_window: str | None
    hit_count: int
    finding_summary: str | None
    executed_by_user_id: str | None
    executed_at: datetime
    created_at: datetime
    updated_at: datetime


class UpsertCaseDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: DecisionVerdict
    confidence: DecisionConfidence = "medium"
    rationale: str = Field(min_length=10, max_length=8000)
    recommended_actions: list[str] = Field(default_factory=list, max_length=25)
    escalated_to_ir: bool = False


class CaseDecisionResponse(BaseModel):
    id: str
    organization_id: str
    hunt_case_id: str
    verdict: DecisionVerdict
    confidence: DecisionConfidence
    rationale: str
    recommended_actions: list[str]
    escalated_to_ir: bool
    decided_by_user_id: str | None
    decided_at: datetime
    created_at: datetime
    updated_at: datetime
