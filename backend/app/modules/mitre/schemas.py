from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

MitreDomain = Literal["enterprise", "mobile", "ics"]
MitreEntityType = Literal[
    "threat_actor",
    "malware",
    "campaign",
    "vulnerability",
    "ioc",
    "intel_item",
    "certin_advisory",
    "hunt_case",
]
EpistemicLabel = Literal[
    "observed_fact",
    "source_claim",
    "analyst_assessment",
    "hypothesis",
    "not_established",
]


class SeedCatalogResponse(BaseModel):
    tactics_created: int
    tactics_existing: int
    techniques_created: int
    techniques_existing: int
    attack_version: str
    catalog_scope: str


class StixImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    bundle: dict[str, object]
    domain: MitreDomain = "enterprise"
    attack_version: str = Field(default="v20.1", min_length=1, max_length=32)
    dry_run: bool = False


class StixImportResponse(BaseModel):
    tactics_upserted: int
    techniques_upserted: int
    subtechniques_upserted: int
    skipped_objects: int
    attack_version: str
    dry_run: bool = False
    tactics_created: int = 0
    tactics_updated: int = 0
    techniques_created: int = 0
    techniques_updated: int = 0
    subtechniques_created: int = 0
    subtechniques_updated: int = 0
    duplicate_objects: int = 0
    older_version_skipped: int = 0
    unchanged_objects: int = 0
    revoked_count: int = 0
    deprecated_count: int = 0
    relationships_valid: int = 0
    relationships_missing_target: int = 0
    duplicate_relationships: int = 0
    supported_object_counts: dict[str, int] = Field(default_factory=dict)
    unsupported_object_counts: dict[str, int] = Field(default_factory=dict)
    failed_objects: list[str] = Field(default_factory=list)


class CreateMitreMappingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    technique_id: str = Field(min_length=5, max_length=24)
    tactic_id: str | None = Field(default=None, max_length=16)
    entity_type: MitreEntityType
    target_id: str | None = None
    source_name: str = Field(min_length=1, max_length=160)
    source_reference_url: str | None = Field(default=None, max_length=2048)
    evidence_summary: str = Field(min_length=1, max_length=4000)
    confidence: int = Field(default=50, ge=0, le=100)
    epistemic_label: EpistemicLabel = "analyst_assessment"
    observed_at: datetime | None = None
    is_shared: bool = False

    @field_validator("technique_id")
    @classmethod
    def norm_tech(cls, v: str) -> str:
        return v.strip().upper()

    @field_validator("tactic_id")
    @classmethod
    def norm_tactic(cls, v: str | None) -> str | None:
        return v.strip().upper() if v and v.strip() else None


class MatrixTechniqueItem(BaseModel):
    technique_id: str
    parent_technique_id: str | None
    is_subtechnique: bool
    name: str
    platforms: list[str]
    is_deprecated: bool
    is_revoked: bool
    catalog_source: str
    explicit_mapping_count: int
    entity_array_count: int
    total_coverage_count: int


class MatrixTacticColumn(BaseModel):
    tactic_id: str
    name: str
    short_name: str
    description: str | None
    display_order: int
    techniques: list[MatrixTechniqueItem]


class MitreMatrixResponse(BaseModel):
    domain: str
    attack_version: str
    catalog_scope: str
    scope_note: str
    tactics: list[MatrixTacticColumn]
    total_techniques: int
    total_mapped_techniques: int
    platforms_available: list[str]


class MitreMappingResponse(BaseModel):
    id: str
    organization_id: str | None
    is_shared: bool
    technique_id: str
    tactic_id: str | None
    entity_type: str
    target_id: str | None
    target_label: str | None
    target_defanged_value: str | None
    source_record_present: bool
    source_name: str
    source_reference_url: str | None
    evidence_summary: str
    confidence: int
    epistemic_label: str
    observed_at: str | None
    created_at: str


class EntityArrayRefItem(BaseModel):
    entity_type: str
    entity_id: str
    label: str
    source_name: str


class TechniqueDetailResponse(BaseModel):
    technique_id: str
    parent_technique_id: str | None
    is_subtechnique: bool
    domain: str
    name: str
    tactic_ids: list[str]
    platforms: list[str]
    description: str | None
    detection_guidance: str | None
    is_deprecated: bool
    is_revoked: bool
    attack_version: str
    catalog_source: str
    reference_url: str | None
    subtechniques: list[MatrixTechniqueItem]
    mappings: list[MitreMappingResponse]
    entity_array_refs: list[EntityArrayRefItem]
