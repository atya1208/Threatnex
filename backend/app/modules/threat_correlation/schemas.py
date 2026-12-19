from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

EntityType = Literal[
    "ioc",
    "threat_actor",
    "malware",
    "campaign",
    "vulnerability",
    "certin_advisory",
    "intel_item",
    "mitre_technique",
]

RelationType = Literal[
    "direct_evidence",
    "shared_ioc",
    "shared_cve",
    "shared_mitre_overlap",
    "shared_intel_item",
    "shared_certin_advisory",
    "co_referenced",
    "analyst_linked",
]

ReviewStatus = Literal["auto_detected", "confirmed", "dismissed"]

EpistemicLabel = Literal[
    "observed_fact",
    "source_claim",
    "analyst_assessment",
    "hypothesis",
    "not_established",
]

RunScope = Literal["org", "all"]

DERIVED_LIMITATION_NOTE = (
    "Derived overlaps (shared IOC, CVE, advisory, or ATT&CK techniques) represent "
    "analytical hypotheses and do not prove attribution or causation."
)


class RunCorrelationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope: RunScope = "org"


class ProvenanceRef(BaseModel):
    source_table: str
    record_id: str | None = None
    source_name: str
    reference_url: str | None = None
    observed_at: str | None = None
    epistemic_label: str = "source_claim"


class EntityCorrelationResponse(BaseModel):
    id: UUID
    organization_id: UUID | None
    is_shared: bool
    left_entity_type: EntityType
    right_entity_type: EntityType
    left_entity_key: str
    right_entity_key: str
    left_entity_id: UUID | None
    right_entity_id: UUID | None
    left_label_snapshot: str
    right_label_snapshot: str
    relation_type: RelationType
    correlation_score: float
    match_reasons: dict[str, object]
    provenance_refs: list[dict[str, object]]
    review_status: ReviewStatus
    epistemic_label: EpistemicLabel
    detector_version: str
    reviewed_by_user_id: UUID | None
    reviewed_at: datetime | None
    created_at: datetime
    updated_at: datetime


class EntityCorrelationFacets(BaseModel):
    by_relation_type: dict[str, int]
    by_review_status: dict[str, int]
    total_direct: int
    total_derived: int


class EntityCorrelationListResponse(BaseModel):
    items: list[EntityCorrelationResponse]
    total: int
    limit: int
    offset: int
    facets: EntityCorrelationFacets


class EntityCorrelationRunResponse(BaseModel):
    id: UUID
    organization_id: UUID | None
    scope: str
    status: str
    entities_scanned: int
    links_created: int
    links_updated: int
    direct_links_found: int
    derived_links_found: int
    duration_ms: int
    error_message: str | None
    started_at: datetime
    finished_at: datetime | None


class ManualCorrelationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    left_entity_type: EntityType
    left_target: str = Field(min_length=1, max_length=120)
    right_entity_type: EntityType
    right_target: str = Field(min_length=1, max_length=120)
    source_name: str = Field(min_length=1, max_length=160)
    summary: str = Field(min_length=1, max_length=2000)
    reference_url: str | None = Field(default=None, max_length=2000)
    correlation_score: float = Field(default=0.85, ge=0.0, le=1.0)
    epistemic_label: EpistemicLabel = "analyst_assessment"
    is_shared: bool = False

    @field_validator("left_target", "right_target", "source_name", "summary")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank.")
        return cleaned


class ReviewCorrelationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    review_status: Literal["confirmed", "dismissed"]


class NeighborhoodNode(BaseModel):
    entity_key: str
    entity_type: str
    entity_id: str | None
    label: str
    depth: int
    is_root: bool = False


class NeighborhoodEdge(BaseModel):
    id: str
    source_key: str
    target_key: str
    relation_type: str
    correlation_score: float
    review_status: str
    epistemic_label: str
    is_hypothesis: bool
    is_shared: bool


class NeighborhoodResponse(BaseModel):
    root_entity_key: str
    depth: int
    max_nodes: int
    min_score: float
    truncated: bool
    nodes: list[NeighborhoodNode]
    edges: list[NeighborhoodEdge]


class EscalateToHuntResponse(BaseModel):
    hunt_case_id: UUID
    case_code: str
    correlation_id: UUID
