from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.modules.bookmarks.schemas import normalize_tags
from app.modules.iocs.schemas import (
    IOCClassification,
    IOCEpistemicLabel,
    IOCSeverity,
)

InputFormat = Literal["txt", "csv"]
ImportDuplicatePolicy = Literal["skip", "merge_sighting"]
ImportBatchStatus = Literal[
    "pending",
    "processing",
    "completed",
    "completed_with_errors",
    "failed",
]
ImportItemStatus = Literal["pending", "created", "merged", "duplicate", "invalid", "failed"]


class BulkImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    input_format: InputFormat
    content: str = Field(..., min_length=1, max_length=524288)
    filename: str | None = Field(default=None, max_length=255)
    source_name: str = Field(..., min_length=1, max_length=160)
    source_reference_url: str | None = Field(default=None, max_length=2048)
    on_duplicate: ImportDuplicatePolicy = "skip"
    default_severity: IOCSeverity = "unknown"
    default_confidence: int = Field(default=50, ge=0, le=100)
    default_classification: IOCClassification = "tlp_amber"
    default_epistemic_label: IOCEpistemicLabel = "source_claim"
    default_tags: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("source_name")
    @classmethod
    def _clean_source_name(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("source_name must not be blank.")
        return cleaned

    @field_validator("default_tags")
    @classmethod
    def _clean_tags(cls, v: list[str]) -> list[str]:
        return normalize_tags(v)


class PreviewRowResult(BaseModel):
    row_number: int
    raw_value: str
    detected_ioc_type: str | None
    normalized_value: str | None
    defanged_value: str | None
    item_status: ImportItemStatus
    error_message: str | None


class PreviewSummary(BaseModel):
    total_rows: int
    would_create: int
    would_merge: int
    duplicates: int
    invalid: int


class BulkImportPreviewResponse(BaseModel):
    input_format: InputFormat
    summary: PreviewSummary
    rows: list[PreviewRowResult]


class ImportBatchSummaryResponse(BaseModel):
    id: str
    organization_id: str
    created_by_user_id: str | None
    source_name: str
    source_reference_url: str | None
    input_format: InputFormat
    filename: str | None
    on_duplicate: ImportDuplicatePolicy
    default_severity: IOCSeverity
    default_confidence: int
    default_classification: IOCClassification
    default_epistemic_label: IOCEpistemicLabel
    default_tags: list[str]
    status: ImportBatchStatus
    total_rows: int
    created_count: int
    merged_count: int
    duplicate_count: int
    invalid_count: int
    failed_count: int
    pending_count: int
    duration_ms: int
    started_at: str
    finished_at: str | None
    created_at: str


class ImportItemResponse(BaseModel):
    id: str
    batch_id: str
    row_number: int
    raw_value: str
    detected_ioc_type: str | None
    normalized_value: str | None
    defanged_value: str | None
    item_status: ImportItemStatus
    error_message: str | None
    ioc_id: str | None
    created_at: str


class ImportBatchDetailResponse(BaseModel):
    batch: ImportBatchSummaryResponse
    items: list[ImportItemResponse]
    items_total: int
    limit: int
    offset: int


class ImportBatchListResponse(BaseModel):
    items: list[ImportBatchSummaryResponse]
    total: int
    limit: int
    offset: int
