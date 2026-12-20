from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, field_validator

SearchRecordType = Literal["all", "intel_item", "certin_advisory"]
SearchSort = Literal["relevance", "newest", "oldest"]
SearchSeverity = Literal["critical", "high", "medium", "low", "info", "unknown"]


class UnifiedSearchResultItem(BaseModel):
    record_type: Literal["intel_item", "certin_advisory"]
    id: str
    title: str
    summary: str | None
    source_name: str
    original_url: str
    region: str
    category: str
    threat_type: str
    severity: str
    cve_ids: list[str]
    published_at: str | None
    collected_at: str
    epistemic_label: str
    relevance_score: float
    matched_terms: list[str]


class SearchFacetCounts(BaseModel):
    by_record_type: dict[str, int]
    by_region: dict[str, int]
    by_category: dict[str, int]
    by_threat_type: dict[str, int]
    by_severity: dict[str, int]


class UnifiedSearchResponse(BaseModel):
    items: list[UnifiedSearchResultItem]
    total: int
    limit: int
    offset: int
    query_text: str | None
    sort: SearchSort
    engine: Literal["postgresql_fts", "parameterized_fallback"]
    facets: SearchFacetCounts


class CreateSavedSearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    query_text: str | None = None
    filters: dict[str, object] = {}

    @field_validator("name")
    @classmethod
    def check_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("name cannot be blank.")
        if len(cleaned) > 120:
            raise ValueError("name cannot exceed 120 characters.")
        return cleaned

    @field_validator("query_text")
    @classmethod
    def check_query(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if len(cleaned) > 256:
            raise ValueError("query_text cannot exceed 256 characters.")
        return cleaned or None


class SavedSearchResponse(BaseModel):
    id: str
    organization_id: str
    owner_user_id: str
    name: str
    query_text: str | None
    filters: dict[str, object]
    created_at: str
    updated_at: str


class SavedSearchListResponse(BaseModel):
    items: list[SavedSearchResponse]
    total: int
