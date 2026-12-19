from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.modules.bookmarks.schemas import normalize_tags

IOCType = Literal["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email"]
IOCStatus = Literal[
    "new",
    "active",
    "monitoring",
    "benign",
    "false_positive",
    "expired",
    "archived",
]
IOCSeverity = Literal["critical", "high", "medium", "low", "info", "unknown"]
IOCClassification = Literal[
    "tlp_clear",
    "tlp_green",
    "tlp_amber",
    "tlp_amber_strict",
    "tlp_red",
    "unclassified",
]
IOCEpistemicLabel = Literal[
    "observed_fact",
    "source_claim",
    "analyst_assessment",
    "hypothesis",
]
DuplicatePolicy = Literal["reject", "merge_sighting"]
IOCSortOrder = Literal["newest", "oldest", "confidence_desc", "sightings_desc"]


class IOCCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ioc_type: IOCType
    value: str = Field(..., min_length=1, max_length=2048)
    on_duplicate: DuplicatePolicy = "reject"
    source_name: str = Field(..., min_length=1, max_length=160)
    source_reference_url: str | None = Field(default=None, max_length=2048)
    intelligence_item_id: UUID | None = None
    certin_advisory_id: UUID | None = None
    status: IOCStatus = "new"
    severity: IOCSeverity = "unknown"
    confidence: int = Field(default=50, ge=0, le=100)
    classification: IOCClassification = "tlp_amber"
    epistemic_label: IOCEpistemicLabel = "source_claim"
    tags: list[str] = Field(default_factory=list, max_length=50)
    description: str | None = Field(default=None, max_length=4000)
    first_seen_at: datetime | None = None
    last_seen_at: datetime | None = None

    @field_validator("source_name")
    @classmethod
    def _clean_source_name(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("source_name must not be blank.")
        return cleaned

    @field_validator("tags")
    @classmethod
    def _clean_tags(cls, v: list[str]) -> list[str]:
        return normalize_tags(v)


class IOCUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: IOCStatus | None = None
    severity: IOCSeverity | None = None
    confidence: int | None = Field(default=None, ge=0, le=100)
    classification: IOCClassification | None = None
    epistemic_label: IOCEpistemicLabel | None = None
    tags: list[str] | None = Field(default=None, max_length=50)
    description: str | None = Field(default=None, max_length=4000)
    first_seen_at: datetime | None = None
    last_seen_at: datetime | None = None
    source_reference_url: str | None = Field(default=None, max_length=2048)

    @field_validator("tags")
    @classmethod
    def _clean_tags(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        return normalize_tags(v)


class IOCResponse(BaseModel):
    id: str
    organization_id: str
    created_by_user_id: str | None
    ioc_type: IOCType
    raw_value: str
    normalized_value: str
    defanged_value: str
    source_name: str
    source_reference_url: str | None
    intelligence_item_id: str | None
    certin_advisory_id: str | None
    status: IOCStatus
    severity: IOCSeverity
    confidence: int
    classification: IOCClassification
    epistemic_label: IOCEpistemicLabel
    tags: list[str]
    description: str | None
    first_seen_at: str | None
    last_seen_at: str | None
    sighting_count: int
    ioc_subtype: str | None = None
    network_scope: str = "unknown"
    is_routable: bool | None = None
    validation_status: str = "valid"
    validation_warnings: list[dict[str, str]] = Field(default_factory=list)
    classified_at: str | None = None
    created_at: str
    updated_at: str


class IOCFacets(BaseModel):
    by_type: dict[str, int]
    by_status: dict[str, int]
    by_severity: dict[str, int]


class IOCListResponse(BaseModel):
    items: list[IOCResponse]
    total: int
    limit: int
    offset: int
    facets: IOCFacets
