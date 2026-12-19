from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

RecommendationCategory = Literal[
    "threat_actor_apt",
    "malware_rat_loader",
    "ransomware_extortion",
    "phishing_fraud_bec",
    "vulnerability_exploitation",
    "ioc_infrastructure",
    "campaign_intelligence",
    "sector_geography",
    "cloud_identity",
    "threat_hunting_detection",
    "certin_gov_advisory",
    "strategic_executive_brief",
]

Severity = Literal["critical", "high", "medium", "low", "info", "unknown"]
ReliabilityTier = Literal["A", "B", "C", "D", "E", "F"]
Freshness = Literal["fresh", "aging", "stale", "unknown"]
EpistemicLabel = Literal[
    "observed_fact", "source_claim", "analyst_assessment", "hypothesis", "not_established"
]
DecisionAction = Literal["accepted", "dismissed", "bookmarked"]
DecisionStateFilter = Literal[
    "new",
    "accepted",
    "dismissed",
    "bookmarked",
    "converted_to_hunt",
    "converted_to_report",
    "active",
    "all",
]

CATEGORY_TO_TEMPLATE: dict[str, str] = {
    "threat_actor_apt": "apt_assessment",
    "malware_rat_loader": "malware_analysis",
    "ransomware_extortion": "ransomware_intelligence",
    "phishing_fraud_bec": "phishing_fraud_campaign",
    "vulnerability_exploitation": "vulnerability_exploitation",
    "ioc_infrastructure": "ioc_infrastructure",
    "campaign_intelligence": "threat_campaign_correlation",
    "sector_geography": "cyber_threat_landscape",
    "cloud_identity": "cloud_threat_assessment",
    "threat_hunting_detection": "threat_hunting_detection",
    "certin_gov_advisory": "security_advisory_certin",
    "strategic_executive_brief": "daily_weekly_brief",
}


class GenerateRecommendationsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    window_days: int = Field(default=30, ge=1, le=365)
    focus_sectors: list[str] | None = Field(default=None, max_length=20)
    focus_regions: list[str] | None = Field(default=None, max_length=20)


class RecommendationDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: DecisionAction
    note: str | None = Field(default=None, max_length=1000)


class ConvertToHuntRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, max_length=240)
    note: str | None = Field(default=None, max_length=1000)


class ConvertToReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, max_length=240)
    note: str | None = Field(default=None, max_length=1000)


class TriggerEntityResponse(BaseModel):
    entity_type: str
    entity_id: str | None = None
    label: str
    source_name: str
    reference_url: str | None = None
    observed_at: str | None = None
    defanged_value: str | None = None


class DecisionRecordResponse(BaseModel):
    decision: str
    note: str | None = None
    user_id: str | None = None
    linked_hunt_case_id: str | None = None
    linked_report_id: str | None = None
    linked_bookmark_id: str | None = None
    decided_at: str


class RecommendationResponse(BaseModel):
    id: str
    dedup_key: str
    category: RecommendationCategory
    title: str
    why_suggested: str
    relevance_score: int
    severity: Severity
    source_reliability: str | None = None
    confidence: int
    epistemic_label: EpistemicLabel
    data_freshness: Freshness
    date_range_start: str | None = None
    date_range_end: str | None = None
    sectors: list[str]
    regions: list[str]
    trigger_entities: list[TriggerEntityResponse]
    suggested_questions: list[str]
    recommended_pivots: list[str]
    recommended_template_key: str
    limitations: str | None = None
    signal_breakdown: dict[str, int]
    engine_version: str
    generated_at: str
    decision: DecisionRecordResponse | None = None


class RecommendationFacets(BaseModel):
    by_category: dict[str, int]
    by_decision: dict[str, int]
    by_freshness: dict[str, int]
    total_active: int
    total_accepted: int
    total_dismissed: int
    total_bookmarked: int
    total_converted_to_hunt: int
    total_converted_to_report: int


class RecommendationListResponse(BaseModel):
    items: list[RecommendationResponse]
    total: int
    limit: int
    offset: int
    facets: RecommendationFacets


class GenerateRecommendationsResponse(BaseModel):
    engine_version: str
    window_days: int
    scanned_records: int
    created_count: int
    updated_count: int
    total_emitted: int
    items: list[RecommendationResponse]


class ConvertToHuntResponse(BaseModel):
    recommendation: RecommendationResponse
    hunt_case_id: str
    case_code: str


class ConvertToReportResponse(BaseModel):
    recommendation: RecommendationResponse
    report_id: str
    report_number: str
