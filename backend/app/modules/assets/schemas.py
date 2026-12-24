from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.modules.assets.matcher import normalize_asset_value

AssetType = Literal["domain", "ip", "cidr", "asn", "product_cpe", "brand", "email_domain"]
AssetCriticality = Literal["crown_jewel", "high", "medium", "low"]


class CreateAssetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_type: AssetType
    value: str = Field(min_length=2, max_length=255)
    criticality: AssetCriticality = "high"
    owner_team: str | None = Field(default=None, max_length=120)
    notes: str | None = Field(default=None, max_length=2000)

    @model_validator(mode="after")
    def validate_asset_format(self) -> CreateAssetRequest:
        normalize_asset_value(self.asset_type, self.value)
        return self


class UpdateAssetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    criticality: AssetCriticality | None = None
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
    owner_team: str | None
    match_reason: str


class AssetMatchResponse(BaseModel):
    checked_candidates: int
    active_watchlist_count: int
    total_hits: int
    hits: list[AssetMatchHit]
