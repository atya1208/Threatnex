from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.modules.assets.matcher import normalize_asset_value

AssetType = Literal["domain", "ip", "cidr", "asn", "product_cpe", "brand", "email_domain"]
AssetCriticality = Literal["crown_jewel", "high", "medium", "low"]
GeoTier = Literal["P1_INDIA", "P2_NEIGHBOURS", "P3_GLOBAL"]
HitSourceType = Literal["intel_item", "ioc", "certin_advisory"]
HitTriageStatus = Literal["new", "triaging", "escalated", "dismissed"]


class CreateAssetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_type: AssetType
    value: str = Field(min_length=2, max_length=255)
    criticality: AssetCriticality = "high"
    geo_tier: GeoTier = "P3_GLOBAL"
    owner_team: str | None = Field(default=None, max_length=120)
    notes: str | None = Field(default=None, max_length=2000)

    @model_validator(mode="after")
    def validate_asset_format(self) -> CreateAssetRequest:
        normalize_asset_value(self.asset_type, self.value)
        return self


class UpdateAssetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    criticality: AssetCriticality | None = None
    geo_tier: GeoTier | None = None
    owner_team: str | None = Field(default=None, max_length=120)
    notes: str | None = Field(default=None, max_length=2000)
    is_active: bool | None = None


class AssetResponse(BaseModel):
    id: str
    organization_id: str
    asset_code: str
    asset_type: AssetType
    value: str
    normalized_value: str
    criticality: AssetCriticality
    geo_tier: GeoTier = "P3_GLOBAL"
    owner_team: str | None
    notes: str | None
    is_active: bool
    created_by_user_id: str | None
    created_at: datetime
    updated_at: datetime


class AssetMatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    candidates: list[str] = Field(min_length=1, max_length=500)


class AssetMatchHit(BaseModel):
    candidate: str
    asset_id: str
    asset_code: str
    asset_type: AssetType
    asset_value: str
    criticality: AssetCriticality
    geo_tier: GeoTier = "P3_GLOBAL"
    owner_team: str | None
    match_reason: str


class AssetMatchResponse(BaseModel):
    checked_candidates: int
    active_watchlist_count: int
    total_hits: int
    hits: list[AssetMatchHit]


class CreateWatchlistHitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_id: UUID
    source_type: HitSourceType
    source_id: UUID
    matched_term: str = Field(min_length=1, max_length=500)
    geo_tier: GeoTier = "P3_GLOBAL"


class WatchlistHitResponse(BaseModel):
    id: str
    organization_id: str
    asset_id: str
    source_type: HitSourceType
    source_id: str
    matched_term: str
    geo_tier: GeoTier
    triage_status: HitTriageStatus
    assigned_user_id: str | None
    linked_hunt_case_id: str | None
    dedup_hash: str
    age_hours: float = 0.0
    sla_target_hours: int = 24
    is_stale: bool = False
    created_at: datetime
    updated_at: datetime


class TriageQueueSummaryResponse(BaseModel):
    total: int = Field(ge=0)
    new_count: int = Field(ge=0)
    triaging_count: int = Field(ge=0)
    escalated_count: int = Field(ge=0)
    dismissed_count: int = Field(ge=0)
    stale_count: int = Field(ge=0)
    p1_india_count: int = Field(ge=0)
    p2_neighbours_count: int = Field(ge=0)
    p3_global_count: int = Field(ge=0)


class UpdateWatchlistHitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    triage_status: HitTriageStatus | None = None
    assigned_user_id: UUID | None = None
    unassign: bool = False


class PromoteHitToHuntRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    existing_hunt_case_id: UUID | None = None
    title: str | None = Field(default=None, max_length=240)
    reuse_existing: bool = False


class PromoteHitToHuntResponse(BaseModel):
    hit_id: str
    hunt_case_id: str
    case_code: str
    created: bool
    reused: bool
    triage_status: HitTriageStatus
