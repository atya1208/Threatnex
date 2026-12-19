from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ReputationProvider = Literal[
    "internal_intel_sightings",
    "certin_crossref",
    "enrichment_signals",
    "public_blocklist_note",
    "manual_provider_report",
]
ReputationVerdict = Literal["malicious", "suspicious", "benign", "unknown", "unavailable"]
RiskBand = Literal["critical", "high", "medium", "low", "unknown"]
DataCompleteness = Literal["complete", "partial", "insufficient"]
EpistemicLabel = Literal["observed_fact", "source_claim", "analyst_assessment", "hypothesis"]


class RecordReputationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: ReputationProvider
    verdict: ReputationVerdict
    provider_score: int | None = Field(default=None, ge=0, le=100)
    confidence: int = Field(default=50, ge=0, le=100)
    source_reference_url: str | None = Field(default=None, max_length=2048)
    evidence_summary: str | None = Field(default=None, max_length=2000)
    raw_signals: dict[str, object] = Field(default_factory=dict)
    limitations: str | None = Field(default=None, max_length=1000)
    epistemic_label: EpistemicLabel = "source_claim"
    ttl_hours: int | None = Field(default=168, ge=1, le=8760)


class EvaluateRiskRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReputationResultResponse(BaseModel):
    id: str
    ioc_id: str
    provider: ReputationProvider
    verdict: ReputationVerdict
    provider_score: int | None
    confidence: int
    source_reference_url: str | None
    evidence_summary: str | None
    raw_signals: dict[str, object]
    limitations: str | None
    epistemic_label: str
    checked_at: str
    expires_at: str | None
    is_stale: bool


class RiskSignalItem(BaseModel):
    code: str
    label: str
    direction: Literal["increase", "decrease", "context"]
    weight: int
    evidence: str
    source: str
    epistemic_label: str


class RiskAssessmentResponse(BaseModel):
    id: str
    ioc_id: str
    assessment_version: str
    risk_band: RiskBand
    risk_score: int | None
    confidence: int
    data_completeness: DataCompleteness
    epistemic_label: str
    signals: list[RiskSignalItem]
    limitations: list[str]
    missing_evidence_count: int
    explanation_summary: str
    assessed_at: str


class IOCRiskDetailResponse(BaseModel):
    ioc_id: str
    ioc_type: str
    defanged_value: str
    latest_assessment: RiskAssessmentResponse | None
    assessment_history: list[RiskAssessmentResponse]
    reputation_results: list[ReputationResultResponse]
    data_limitations_notice: str


class RiskSummaryResponse(BaseModel):
    total_iocs: int
    assessed_iocs: int
    unassessed_iocs: int
    by_risk_band: dict[str, int]
    by_data_completeness: dict[str, int]
