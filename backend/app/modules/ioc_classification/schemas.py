from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from app.modules.iocs.schemas import IOCType


class InspectEntryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    value: str = Field(..., min_length=1, max_length=2048)
    ioc_type: IOCType | None = None


class ClassificationInspectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entries: list[InspectEntryRequest] = Field(..., min_length=1, max_length=100)


class WarningItem(BaseModel):
    code: str
    message: str


class ClassificationEntryResponse(BaseModel):
    raw_value: str
    validation_status: str
    detected_ioc_type: str | None
    normalized_value: str | None
    defanged_value: str | None
    ioc_subtype: str | None
    network_scope: str
    is_routable: bool | None
    warnings: list[WarningItem]
    metadata: dict[str, object]
    error_message: str | None


class InspectSummaryCounts(BaseModel):
    total: int
    valid: int
    warning: int
    invalid: int
    by_type: dict[str, int]
    by_subtype: dict[str, int]


class ClassificationInspectResponse(BaseModel):
    classifier_version: str
    summary: InspectSummaryCounts
    results: list[ClassificationEntryResponse]


class ReclassifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reclassify_all: bool = False


class ReclassifyResponse(BaseModel):
    scanned: int
    updated: int
    valid_count: int
    warning_count: int
    invalid_count: int


class ClassificationSummaryResponse(BaseModel):
    total_iocs: int
    by_validation_status: dict[str, int]
    by_network_scope: dict[str, int]
    by_subtype: dict[str, int]
    top_warnings: dict[str, int]
