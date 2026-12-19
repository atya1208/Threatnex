from __future__ import annotations

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

BookmarkRecordType = Literal["intel_item", "certin_advisory"]
BookmarkClassification = Literal[
    "tlp_clear",
    "tlp_green",
    "tlp_amber",
    "tlp_amber_strict",
    "tlp_red",
    "unclassified",
]
BookmarkPriority = Literal["low", "medium", "high", "critical"]
BookmarkEpistemicLabel = Literal[
    "observed_fact",
    "source_claim",
    "analyst_assessment",
    "hypothesis",
]
ArchiveState = Literal["active", "archived", "all"]

MAX_TAGS = 20
MAX_TAG_LEN = 40


def normalize_tags(raw: list[str] | None) -> list[str]:
    if not raw:
        return []
    seen: set[str] = set()
    result: list[str] = []
    for item in raw:
        tag = item.strip().lower()
        if not tag:
            continue
        if len(tag) > MAX_TAG_LEN:
            tag = tag[:MAX_TAG_LEN]
        if tag not in seen:
            seen.add(tag)
            result.append(tag)
        if len(result) >= MAX_TAGS:
            break
    return result


class BookmarkCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    record_type: BookmarkRecordType
    record_id: UUID
    tags: list[str] = Field(default_factory=list, max_length=50)
    classification: BookmarkClassification = "tlp_green"
    priority: BookmarkPriority = "medium"
    folder: str = Field(default="general", min_length=1, max_length=64)
    annotation: str | None = Field(default=None, max_length=4000)
    epistemic_label: BookmarkEpistemicLabel = "analyst_assessment"

    @field_validator("folder")
    @classmethod
    def _clean_folder(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if not cleaned:
            raise ValueError("Folder must not be blank.")
        return cleaned

    @field_validator("tags")
    @classmethod
    def _clean_tags(cls, v: list[str]) -> list[str]:
        return normalize_tags(v)


class BookmarkUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tags: list[str] | None = Field(default=None, max_length=50)
    classification: BookmarkClassification | None = None
    priority: BookmarkPriority | None = None
    folder: str | None = Field(default=None, min_length=1, max_length=64)
    annotation: str | None = Field(default=None, max_length=4000)
    epistemic_label: BookmarkEpistemicLabel | None = None
    is_archived: bool | None = None

    @field_validator("folder")
    @classmethod
    def _clean_folder(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip().lower()
        if not cleaned:
            raise ValueError("Folder must not be blank.")
        return cleaned

    @field_validator("tags")
    @classmethod
    def _clean_tags(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        return normalize_tags(v)


class BookmarkResponse(BaseModel):
    id: str
    organization_id: str
    created_by_user_id: str | None
    record_type: BookmarkRecordType
    intel_item_id: str | None
    certin_advisory_id: str | None
    source_record_present: bool
    title_snapshot: str
    source_name_snapshot: str
    original_url_snapshot: str
    published_at_snapshot: str | None
    collected_at_snapshot: str
    tags: list[str]
    classification: BookmarkClassification
    priority: BookmarkPriority
    folder: str
    annotation: str | None
    epistemic_label: BookmarkEpistemicLabel
    is_archived: bool
    archived_at: str | None
    created_at: str
    updated_at: str


class BookmarkFacets(BaseModel):
    total_active: int
    total_archived: int
    by_classification: dict[str, int]
    by_folder: dict[str, int]
    top_tags: dict[str, int]


class BookmarkListResponse(BaseModel):
    items: list[BookmarkResponse]
    total: int
    limit: int
    offset: int
    facets: BookmarkFacets
