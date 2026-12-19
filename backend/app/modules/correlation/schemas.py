from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

RelationType = Literal[
    "exact_duplicate",
    "near_duplicate",
    "shared_ioc",
    "shared_cve",
    "shared_mitre",
]
ReviewStatus = Literal["auto_detected", "confirmed", "dismissed"]
CorrelationScope = Literal["org", "all"]
CorrelationRunStatus = Literal["ok", "error"]


class CorrelationRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scope: CorrelationScope = "org"
    max_items: int = Field(default=250, ge=1, le=500)


class CorrelationReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    review_status: Literal["confirmed", "dismissed"]


class CorrelatedItemSummary(BaseModel):
    id: str
    organization_id: str | None
    scope: Literal["org", "shared"]
    source_name_snapshot: str
    canonical_url: str
    title: str
    published_at: str | None
    collected_at: str
    epistemic_label: str


class CorrelationResponse(BaseModel):
    id: str
    organization_id: str | None
    scope: Literal["org", "shared"]
    left_item: CorrelatedItemSummary
    right_item: CorrelatedItemSummary
    relation_type: RelationType
    similarity_score: float
    match_reasons: dict[str, object]
    review_status: ReviewStatus
    epistemic_label: str
    detector_version: str
    reviewed_by_user_id: str | None
    reviewed_at: str | None
    created_at: str
    updated_at: str


class CorrelationListResponse(BaseModel):
    items: list[CorrelationResponse]
    total: int
    limit: int
    offset: int
    summary_counts: dict[str, int]


class CorrelationRunResponse(BaseModel):
    id: str
    organization_id: str | None
    triggered_by_user_id: str | None
    scope: CorrelationScope
    status: CorrelationRunStatus
    items_compared: int
    links_created: int
    links_updated: int
    exact_duplicates_found: int
    duration_ms: int
    error_message: str | None
    started_at: str
    finished_at: str | None


class CorrelationRunListResponse(BaseModel):
    items: list[CorrelationRunResponse]
    total: int
    limit: int
    offset: int
