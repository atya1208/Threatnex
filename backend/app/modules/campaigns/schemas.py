from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

CampaignType = Literal[
    "espionage",
    "ransomware",
    "financial_fraud",
    "supply_chain",
    "disinformation",
    "sabotage",
    "credential_harvesting",
    "opportunistic",
    "other",
    "unknown",
]
CampaignStatus = Literal["active", "suspected", "contained", "historic", "unknown"]
EpistemicLabel = Literal["observed_fact", "source_claim", "analyst_assessment", "hypothesis"]
Classification = Literal[
    "tlp_clear", "tlp_green", "tlp_amber", "tlp_amber_strict", "tlp_red", "unclassified"
]
CampaignLinkType = Literal[
    "threat_actor_link",
    "malware_link",
    "ioc_link",
    "intel_item",
    "certin_advisory",
    "external_report",
    "analyst_note",
]
KillChainPhase = Literal[
    "reconnaissance",
    "resource_development",
    "initial_access",
    "execution",
    "persistence",
    "privilege_escalation",
    "defense_evasion",
    "credential_access",
    "discovery",
    "lateral_movement",
    "collection",
    "command_and_control",
    "exfiltration",
    "impact",
    "unspecified",
]
CampaignSortOrder = Literal["updated_desc", "name_asc", "confidence_desc"]


class CampaignCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=160)
    slug: str | None = Field(default=None, max_length=160)
    aliases: list[str] = Field(default_factory=list, max_length=50)
    campaign_type: CampaignType = "unknown"
    status: CampaignStatus = "unknown"
    objective: str | None = Field(default=None, max_length=4000)
    description: str | None = Field(default=None, max_length=8000)
    target_sectors: list[str] = Field(default_factory=list, max_length=40)
    target_regions: list[str] = Field(default_factory=list, max_length=40)
    cve_ids: list[str] = Field(default_factory=list, max_length=100)
    mitre_techniques: list[str] = Field(default_factory=list, max_length=100)
    first_observed_at: datetime | None = None
    last_observed_at: datetime | None = None
    confidence: int = Field(default=50, ge=0, le=100)
    epistemic_label: EpistemicLabel = "analyst_assessment"
    classification: Classification = "tlp_amber"
    is_shared: bool = False


class CampaignUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=160)
    aliases: list[str] | None = Field(default=None, max_length=50)
    campaign_type: CampaignType | None = None
    status: CampaignStatus | None = None
    objective: str | None = Field(default=None, max_length=4000)
    description: str | None = Field(default=None, max_length=8000)
    target_sectors: list[str] | None = Field(default=None, max_length=40)
    target_regions: list[str] | None = Field(default=None, max_length=40)
    cve_ids: list[str] | None = Field(default=None, max_length=100)
    mitre_techniques: list[str] | None = Field(default=None, max_length=100)
    first_observed_at: datetime | None = None
    last_observed_at: datetime | None = None
    confidence: int | None = Field(default=None, ge=0, le=100)
    epistemic_label: EpistemicLabel | None = None
    classification: Classification | None = None


class CampaignLinkCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    link_type: CampaignLinkType
    kill_chain_phase: KillChainPhase = "unspecified"
    threat_actor_id: str | None = None
    malware_id: str | None = None
    ioc_id: str | None = None
    intelligence_item_id: str | None = None
    certin_advisory_id: str | None = None
    source_name: str = Field(min_length=1, max_length=160)
    source_reference_url: str | None = Field(default=None, max_length=2048)
    summary: str = Field(min_length=1, max_length=4000)
    confidence: int = Field(default=50, ge=0, le=100)
    epistemic_label: EpistemicLabel = "source_claim"
    event_at: datetime | None = None
    is_shared: bool = False


class CampaignLinkResponse(BaseModel):
    id: str
    organization_id: str | None
    campaign_id: str
    link_type: CampaignLinkType
    kill_chain_phase: KillChainPhase
    threat_actor_id: str | None
    malware_id: str | None
    ioc_id: str | None
    intelligence_item_id: str | None
    certin_advisory_id: str | None
    source_name: str
    source_reference_url: str | None
    summary: str
    confidence: int
    epistemic_label: str
    event_at: str | None
    source_record_present: bool
    linked_label: str | None = None
    linked_defanged_value: str | None = None
    linked_ioc_type: str | None = None
    linked_url: str | None = None
    created_at: str


class CampaignResponse(BaseModel):
    id: str
    organization_id: str | None
    is_shared: bool
    name: str
    slug: str
    aliases: list[str]
    campaign_type: CampaignType
    status: CampaignStatus
    objective: str | None
    description: str | None
    target_sectors: list[str]
    target_regions: list[str]
    cve_ids: list[str]
    mitre_techniques: list[str]
    first_observed_at: str | None
    last_observed_at: str | None
    confidence: int
    epistemic_label: str
    classification: str
    link_count: int = 0
    created_at: str
    updated_at: str


class CampaignDetailResponse(CampaignResponse):
    links: list[CampaignLinkResponse]
    by_link_type: dict[str, int]
    by_kill_chain_phase: dict[str, int]
    has_campaign_evidence: bool
    evidence_limitation_notice: str | None = None


class CampaignFacets(BaseModel):
    by_campaign_type: dict[str, int]
    by_status: dict[str, int]
    by_region: dict[str, int]
    total_links: int


class CampaignListResponse(BaseModel):
    items: list[CampaignResponse]
    total: int
    limit: int
    offset: int
    facets: CampaignFacets
