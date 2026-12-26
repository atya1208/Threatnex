from __future__ import annotations

from typing import Literal

from pydantic import BaseModel

FetchRunStatus = Literal["ok", "error", "rate_limited", "ssrf_blocked"]


class IntelligenceItemResponse(BaseModel):
    id: str
    organization_id: str | None
    source_id: str
    source_name_snapshot: str
    external_id: str | None
    canonical_url: str
    title: str
    summary: str | None
    raw_categories: list[str]
    published_at: str | None
    collected_at: str
    content_hash: str
    epistemic_label: str


class IntelligenceItemListResponse(BaseModel):
    items: list[IntelligenceItemResponse]
    total: int
    limit: int
    offset: int


class FeedFetchRunResponse(BaseModel):
    id: str
    organization_id: str | None
    source_id: str
    triggered_by_user_id: str | None
    status: FetchRunStatus
    http_status: int | None
    items_fetched: int
    items_created: int
    items_skipped: int
    duration_ms: int
    error_message: str | None
    started_at: str
    finished_at: str | None


class FeedFetchRunListResponse(BaseModel):
    items: list[FeedFetchRunResponse]
    total: int
    limit: int
    offset: int


class BatchFetchResponse(BaseModel):
    runs: list[FeedFetchRunResponse]
    total_sources_attempted: int


class FeedRetentionResponse(BaseModel):
    items_pruned: int
    iocs_pruned: int
    runs_pruned: int
    dry_run: bool
