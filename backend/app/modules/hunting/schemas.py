from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

HuntStatus = Literal["open", "active", "monitoring", "closed"]
HuntPriority = Literal["low", "medium", "high", "critical"]
Classification = Literal[
    "tlp_clear", "tlp_green", "tlp_amber", "tlp_amber_strict", "tlp_red", "unclassified"
]
EpistemicLabel = Literal[
    "observed_fact", "source_claim", "analyst_assessment", "hypothesis", "not_established"
]
NodeType = Literal[
    "ioc",
    "domain",
    "ip",
    "asn",
    "certificate",
    "url",
    "hash",
    "email",
    "threat_actor",
    "malware",
    "campaign",
    "vulnerability",
    "certin_advisory",
    "intel_item",
    "custom_artifact",
]
RelationType = Literal[
    "resolves_to",
    "hosted_in_asn",
    "uses_certificate",
    "shares_certificate",
    "attributed_to",
    "delivers",
    "part_of_campaign",
    "exploits_cve",
    "references",
    "co_occurs_with",
    "analyst_hypothesis",
]
CollectionMethod = Literal[
    "api_enrichment",
    "manual_pivot",
    "feed_ingest",
    "certin_advisory",
    "analyst_observation",
    "sandbox_note",
    "external_report",
]
DataClass = Literal[
    "transient_noise",
    "intelligence_items",
    "bookmarks",
    "enrichment_cache",
    "hunt_evidence",
]


class DetectionArtifact(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=64)
    artifact_type: Literal["yara", "sigma", "snort", "hunt_query"]
    title: str = Field(min_length=1, max_length=180)
    rule_body: str = Field(min_length=1, max_length=20000)
    epistemic_label: Literal["analyst_assessment", "hypothesis"] = "hypothesis"
    notes: str | None = Field(default=None, max_length=2000)


class HuntCaseCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=240)
    hypothesis: str | None = Field(default=None, max_length=4000)
    summary: str | None = Field(default=None, max_length=4000)
    priority: HuntPriority = "medium"
    classification: Classification = "tlp_amber"
    tags: list[str] = Field(default_factory=list, max_length=30)
    seed_entity_type: NodeType | None = None
    seed_entity_id: str | None = None
    seed_label: str | None = Field(default=None, max_length=240)


class HuntCaseUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=240)
    hypothesis: str | None = Field(default=None, max_length=4000)
    summary: str | None = Field(default=None, max_length=4000)
    status: HuntStatus | None = None
    priority: HuntPriority | None = None
    classification: Classification | None = None
    tags: list[str] | None = Field(default=None, max_length=30)
    assigned_user_id: str | None = None
    detection_artifacts: list[DetectionArtifact] | None = Field(default=None, max_length=40)
    is_preserved: bool | None = None
    retention_hold_reason: str | None = Field(default=None, max_length=1000)


class HuntNodeCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_type: NodeType
    label: str = Field(min_length=1, max_length=240)
    node_key: str | None = Field(default=None, max_length=255)
    defanged_value: str | None = Field(default=None, max_length=500)
    source_name: str = Field(min_length=1, max_length=160)
    reference_url: str | None = Field(default=None, max_length=2048)
    confidence: int = Field(default=50, ge=0, le=100)
    epistemic_label: EpistemicLabel = "source_claim"
    metadata: dict[str, object] = Field(default_factory=dict)
    is_manual_pivot: bool = False
    connect_from_node_id: str | None = None
    relation_type: RelationType = "analyst_hypothesis"


class HuntEdgeCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_node_id: str
    target_node_id: str
    relation_type: RelationType
    label: str | None = Field(default=None, max_length=160)
    is_hypothesis: bool = False
    source_name: str = Field(min_length=1, max_length=160)
    reference_url: str | None = Field(default=None, max_length=2048)
    confidence: int = Field(default=50, ge=0, le=100)
    epistemic_label: EpistemicLabel = "source_claim"


class HuntEvidenceCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str | None = None
    title: str = Field(min_length=1, max_length=240)
    collection_method: CollectionMethod = "analyst_observation"
    source_name: str = Field(min_length=1, max_length=160)
    reference_url: str | None = Field(default=None, max_length=2048)
    defanged_indicator: str | None = Field(default=None, max_length=500)
    summary: str = Field(min_length=1, max_length=4000)
    observed_at: datetime | None = None
    confidence: int = Field(default=50, ge=0, le=100)
    epistemic_label: EpistemicLabel = "source_claim"
    is_preserved: bool = True
    retention_hold_reason: str | None = Field(default=None, max_length=1000)


class HuntNoteCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_type: Literal["analyst_note", "decision"] = "analyst_note"
    title: str = Field(min_length=1, max_length=240)
    details: str | None = Field(default=None, max_length=4000)
    epistemic_label: EpistemicLabel = "analyst_assessment"


class RetentionPolicyUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    retention_hours: int = Field(ge=1, le=87600)
    auto_cleanup_enabled: bool = False
    protect_case_evidence: bool = True
    protect_report_linked: bool = True


class PreserveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=1000)


class HuntNodeResponse(BaseModel):
    id: str
    node_type: str
    node_key: str
    label: str
    defanged_value: str | None
    ioc_id: str | None
    threat_actor_id: str | None
    malware_id: str | None
    campaign_id: str | None
    vulnerability_id: str | None
    certin_advisory_id: str | None
    intelligence_item_id: str | None
    metadata: dict[str, object]
    source_name: str
    reference_url: str | None
    confidence: int
    epistemic_label: str
    collected_at: str


class HuntEdgeResponse(BaseModel):
    id: str
    source_node_id: str
    target_node_id: str
    relation_type: str
    label: str | None
    is_hypothesis: bool
    source_name: str
    reference_url: str | None
    confidence: int
    epistemic_label: str
    collected_at: str


class HuntEvidenceResponse(BaseModel):
    id: str
    node_id: str | None
    title: str
    collection_method: str
    source_name: str
    reference_url: str | None
    defanged_indicator: str | None
    summary: str
    observed_at: str | None
    collected_at: str
    confidence: int
    epistemic_label: str
    is_preserved: bool
    retention_hold_reason: str | None


class HuntTimelineEventResponse(BaseModel):
    id: str
    step_number: int
    event_type: str
    title: str
    details: str | None
    payload: dict[str, object]
    epistemic_label: str
    occurred_at: str


class HuntCaseSummaryResponse(BaseModel):
    id: str
    case_code: str
    title: str
    status: HuntStatus
    priority: HuntPriority
    classification: Classification
    tags: list[str]
    is_preserved: bool
    cloned_from_case_id: str | None
    node_count: int = 0
    edge_count: int = 0
    evidence_count: int = 0
    created_at: str
    updated_at: str


class HuntCaseCounts(BaseModel):
    total: int
    open: int
    active: int
    monitoring: int
    closed: int
    preserved: int


class HuntCaseListResponse(BaseModel):
    items: list[HuntCaseSummaryResponse]
    total: int
    limit: int
    offset: int
    counts: HuntCaseCounts


class HuntCaseDetailResponse(HuntCaseSummaryResponse):
    hypothesis: str | None
    summary: str | None
    retention_hold_reason: str | None
    closed_at: str | None
    detection_artifacts: list[dict[str, object]]
    nodes: list[HuntNodeResponse]
    nodes_total: int
    truncated: bool
    edges: list[HuntEdgeResponse]
    evidence: list[HuntEvidenceResponse]
    timeline_events: list[HuntTimelineEventResponse]
    recommended_next_steps: list[dict[str, str]]
