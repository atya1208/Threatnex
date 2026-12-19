from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ProcessingStatus = Literal["pending", "processed", "failed"]
ProcessingMode = Literal["pending", "reprocess_all", "single_item"]
ProcessingRunStatus = Literal["ok", "partial", "error"]


class ExtractedIOCs(BaseModel):
    ipv4: list[str] = []
    domains: list[str] = []
    urls: list[str] = []
    hashes: list[str] = []
    emails: list[str] = []


class ProcessingRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reprocess_all: bool = False


class ProcessingPreviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(default="", max_length=500)
    text: str = Field(..., max_length=20000)


class ProcessingPreviewResponse(BaseModel):
    processor_version: str
    normalized_title: str
    cleaned_text: str
    word_count: int
    normalized_fingerprint: str
    extracted_iocs: ExtractedIOCs
    cve_ids: list[str]
    mitre_techniques: list[str]


class ProcessingItemResponse(BaseModel):
    id: str
    organization_id: str | None
    scope: Literal["org", "shared"]
    source_name_snapshot: str
    canonical_url: str
    original_title: str
    published_at: str | None
    collected_at: str
    content_hash: str
    epistemic_label: str
    normalized_title: str | None
    cleaned_text: str | None
    normalized_fingerprint: str | None
    extracted_iocs: ExtractedIOCs
    cve_ids: list[str]
    mitre_techniques: list[str]
    word_count: int
    processing_status: ProcessingStatus
    processor_version: str | None
    processed_at: str | None


class ProcessingItemListResponse(BaseModel):
    items: list[ProcessingItemResponse]
    total: int
    limit: int
    offset: int
    status_counts: dict[str, int]


class ProcessingRunResponse(BaseModel):
    id: str
    organization_id: str | None
    triggered_by_user_id: str | None
    mode: ProcessingMode
    status: ProcessingRunStatus
    items_scanned: int
    items_processed: int
    items_failed: int
    duration_ms: int
    error_message: str | None
    started_at: str
    finished_at: str | None


class ProcessingRunListResponse(BaseModel):
    items: list[ProcessingRunResponse]
    total: int
    limit: int
    offset: int
