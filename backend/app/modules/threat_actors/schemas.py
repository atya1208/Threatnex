from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ActorType = Literal["nation_state", "cybercrime", "hacktivist", "insider", "unknown"]
Sophistication = Literal[
    "none", "minimal", "intermediate", "advanced", "expert", "strategic", "unknown"
]
PrimaryMotivation = Literal[
    "espionage", "financial", "sabotage", "ideology", "notoriety", "unknown"
]
ActivityStatus = Literal["active", "dormant", "historic", "unknown"]
EpistemicLabel = Literal["observed_fact", "source_claim", "analyst_assessment", "hypothesis"]
Classification = Literal[
    "tlp_clear", "tlp_green", "tlp_amber", "tlp_amber_strict", "tlp_red", "unclassified"
]
EvidenceType = Literal[
    "ioc_link", "intel_item", "certin_advisory", "external_report", "analyst_note"
]
ActorSortOrder = Literal["updated_desc", "name_asc", "confidence_desc"]


class ThreatActorCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=160)
    slug: str | None = Field(default=None, max_length=160)
    aliases: list[str] = Field(default_factory=list, max_length=50)
    actor_type: ActorType = "unknown"
    sophistication: Sophistication = "unknown"
    primary_motivation: PrimaryMotivation = "unknown"
    suspected_origin: str | None = Field(default=None, max_length=120)
    target_sectors: list[str] = Field(default_factory=list, max_length=40)
    target_regions: list[str] = Field(default_factory=list, max_length=40)
    mitre_techniques: list[str] = Field(default_factory=list, max_length=100)
    description: str | None = Field(default=None, max_length=8000)
    activity_status: ActivityStatus = "unknown"
    first_seen_at: datetime | None = None
    last_seen_at: datetime | None = None
    attribution_confidence: int = Field(default=50, ge=0, le=100)
    epistemic_label: EpistemicLabel = "analyst_assessment"
    classification: Classification = "tlp_amber"
    is_shared: bool = False


class ThreatActorUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=160)
    aliases: list[str] | None = Field(default=None, max_length=50)
    actor_type: ActorType | None = None
    sophistication: Sophistication | None = None
    primary_motivation: PrimaryMotivation | None = None
    suspected_origin: str | None = Field(default=None, max_length=120)
    target_sectors: list[str] | None = Field(default=None, max_length=40)
    target_regions: list[str] | None = Field(default=None, max_length=40)
    mitre_techniques: list[str] | None = Field(default=None, max_length=100)
    description: str | None = Field(default=None, max_length=8000)
    activity_status: ActivityStatus | None = None
    first_seen_at: datetime | None = None
    last_seen_at: datetime | None = None
    attribution_confidence: int | None = Field(default=None, ge=0, le=100)
    epistemic_label: EpistemicLabel | None = None
    classification: Classification | None = None


class EvidenceCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_type: EvidenceType
    ioc_id: str | None = None
    intelligence_item_id: str | None = None
    certin_advisory_id: str | None = None
    source_name: str = Field(min_length=1, max_length=160)
    source_reference_url: str | None = Field(default=None, max_length=2048)
    summary: str = Field(min_length=1, max_length=4000)
    confidence: int = Field(default=50, ge=0, le=100)
    epistemic_label: EpistemicLabel = "source_claim"
    observed_at: datetime | None = None
    is_shared: bool = False


class EvidenceResponse(BaseModel):
    id: str
    organization_id: str | None
    actor_id: str
    evidence_type: EvidenceType
    ioc_id: str | None
    intelligence_item_id: str | None
    certin_advisory_id: str | None
    source_name: str
    source_reference_url: str | None
    summary: str
    confidence: int
    epistemic_label: str
    observed_at: str | None
    source_record_present: bool
    linked_label: str | None = None
    linked_defanged_value: str | None = None
    linked_ioc_type: str | None = None
    linked_url: str | None = None
    created_at: str


class ThreatActorResponse(BaseModel):
    id: str
    organization_id: str | None
    is_shared: bool
    name: str
    slug: str
    aliases: list[str]
    actor_type: ActorType
    sophistication: Sophistication
    primary_motivation: PrimaryMotivation
    suspected_origin: str | None
    target_sectors: list[str]
    target_regions: list[str]
    mitre_techniques: list[str]
    description: str | None
    activity_status: ActivityStatus
    first_seen_at: str | None
    last_seen_at: str | None
    attribution_confidence: int
    epistemic_label: str
    classification: str
    evidence_count: int = 0
    created_at: str
    updated_at: str


class ThreatActorDetailResponse(ThreatActorResponse):
    evidence: list[EvidenceResponse]
    has_attribution_evidence: bool
    attribution_limitation_notice: str | None = None


class ThreatActorFacets(BaseModel):
    by_actor_type: dict[str, int]
    by_motivation: dict[str, int]
    by_status: dict[str, int]
    total_evidence_links: int


class ThreatActorListResponse(BaseModel):
    items: list[ThreatActorResponse]
    total: int
    limit: int
    offset: int
    facets: ThreatActorFacets
