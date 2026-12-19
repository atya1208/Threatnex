from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

GlobalScope = Literal["international", "all"]
ItemCategory = Literal["cert_advisory", "news", "vulnerability", "threat_research", "ioc_feed"]
ThreatType = Literal[
    "apt",
    "ransomware",
    "vulnerability",
    "phishing",
    "malware",
    "supply_chain",
    "advisory",
    "general",
]
SeverityHint = Literal["critical", "high", "medium", "low", "info", "unknown"]
GlobalTriageStatus = Literal["new", "reviewed", "archived"]


class UpdateGlobalItemTriageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    triage_status: GlobalTriageStatus


class GlobalFeedItemResponse(BaseModel):
    id: str
    organization_id: str | None
    scope: Literal["org", "shared"]
    source_id: str
    source_name_snapshot: str
    reliability_tier: str
    external_id: str | None
    canonical_url: str
    title: str
    summary: str | None
    raw_categories: list[str]
    region: str
    category: ItemCategory
    threat_type: ThreatType
    severity_hint: SeverityHint
    cve_ids: list[str]
    triage_status: GlobalTriageStatus
    published_at: str | None
    collected_at: str
    content_hash: str
    epistemic_label: str


class GlobalFreshnessSummary(BaseModel):
    healthy: int = 0
    stale: int = 0
    failing: int = 0
    rate_limited: int = 0
    never_fetched: int = 0


class GlobalFacetCounts(BaseModel):
    categories: dict[str, int]
    threat_types: dict[str, int]
    severities: dict[str, int]
    regions: dict[str, int]


class GlobalFeedListResponse(BaseModel):
    items: list[GlobalFeedItemResponse]
    total: int
    limit: int
    offset: int
    facets: GlobalFacetCounts
    freshness: GlobalFreshnessSummary


class ClassifyBackfillResponse(BaseModel):
    scanned: int
    updated: int


class GlobalFetchBatchResponse(BaseModel):
    sources_attempted: int
    succeeded: int
    failed: int
    rate_limited: int
    ssrf_blocked: int
