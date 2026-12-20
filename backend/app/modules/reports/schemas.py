from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

WorkflowStatus = Literal["draft", "reviewed", "approved", "superseded"]
Classification = Literal[
    "tlp_clear", "tlp_green", "tlp_amber", "tlp_amber_strict", "tlp_red", "unclassified"
]
EpistemicLabel = Literal[
    "observed_fact", "source_claim", "analyst_assessment", "hypothesis", "not_established"
]
SourceContextType = Literal[
    "blank",
    "ioc",
    "threat_actor",
    "malware",
    "campaign",
    "vulnerability",
    "certin_advisory",
    "intel_item",
    "hunt_case",
]
EvidenceEntityType = Literal[
    "ioc",
    "intel_item",
    "certin_advisory",
    "threat_actor",
    "malware",
    "campaign",
    "vulnerability",
    "external_reference",
    "analyst_note",
]
ArtifactType = Literal["yara", "sigma", "snort", "hunt_query"]
VisualStyle = Literal["monochrome_print", "color_ops"]
ExportFormat = Literal["docx", "pdf", "html"]


class ReportSection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=64)
    key: str = Field(min_length=1, max_length=64)
    heading: str = Field(min_length=1, max_length=180)
    body: str = Field(default="", max_length=20000)
    epistemic_label: EpistemicLabel = "analyst_assessment"
    enabled: bool = True
    order: int = Field(default=0, ge=0, le=200)


class DetectionArtifact(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=64)
    artifact_type: ArtifactType
    title: str = Field(min_length=1, max_length=180)
    rule_body: str = Field(min_length=1, max_length=20000)
    epistemic_label: Literal["analyst_assessment", "hypothesis"] = "hypothesis"
    notes: str | None = Field(default=None, max_length=2000)


class VisualsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    style: VisualStyle = "monochrome_print"
    show_process_flow: bool = True
    show_timeline: bool = False
    show_severity_chart: bool = True
    show_mitre_matrix: bool = False
    show_source_coverage: bool = True


class ReportCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    template_key: str = Field(min_length=1, max_length=64)
    title: str | None = Field(default=None, max_length=240)
    subtitle: str | None = Field(default=None, max_length=240)
    classification: Classification = "tlp_amber"
    handling_note: str | None = Field(default=None, max_length=240)
    reporting_period_start: datetime | None = None
    reporting_period_end: datetime | None = None
    confidence: int = Field(default=50, ge=0, le=100)
    epistemic_label: EpistemicLabel = "analyst_assessment"
    source_context_type: SourceContextType = "blank"
    source_context_id: str | None = None


class ReportUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=240)
    subtitle: str | None = Field(default=None, max_length=240)
    classification: Classification | None = None
    handling_note: str | None = Field(default=None, max_length=240)
    reporting_period_start: datetime | None = None
    reporting_period_end: datetime | None = None
    confidence: int | None = Field(default=None, ge=0, le=100)
    epistemic_label: EpistemicLabel | None = None
    sections: list[ReportSection] | None = Field(default=None, max_length=40)
    detection_artifacts: list[DetectionArtifact] | None = Field(default=None, max_length=40)
    visuals_config: VisualsConfig | None = None
    is_preserved: bool | None = None
    retention_hold_reason: str | None = Field(default=None, max_length=1000)


class ReportEvidenceCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    citation_key: str | None = Field(default=None, max_length=32)
    entity_type: EvidenceEntityType
    target_id: str | None = None
    title_snapshot: str | None = Field(default=None, max_length=500)
    source_name_snapshot: str | None = Field(default=None, max_length=160)
    reference_url_snapshot: str | None = Field(default=None, max_length=2048)
    defanged_indicator_snapshot: str | None = Field(default=None, max_length=500)
    observed_at_snapshot: datetime | None = None
    epistemic_label: EpistemicLabel = "source_claim"
    confidence: int = Field(default=50, ge=0, le=100)
    excerpt: str | None = Field(default=None, max_length=4000)


class ReportWorkflowRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_status: Literal["reviewed", "approved"]
    review_notes: str | None = Field(default=None, max_length=4000)


class ReportForkRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    change_summary: str | None = Field(default=None, max_length=1000)
    mark_parent_superseded: bool = False


class ReportExportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    format: ExportFormat
    visual_style: VisualStyle = "monochrome_print"


class TemplateInfoResponse(BaseModel):
    key: str
    name: str
    category: str
    description: str
    recommended_contexts: list[str]
    default_visuals: dict[str, object]
    section_count: int


class ReportEvidenceResponse(BaseModel):
    id: str
    citation_key: str
    entity_type: str
    title_snapshot: str
    source_name_snapshot: str
    reference_url_snapshot: str | None
    defanged_indicator_snapshot: str | None
    observed_at_snapshot: str | None
    collected_at_snapshot: str
    epistemic_label: str
    confidence: int
    excerpt: str | None
    created_at: str


class ReportVersionResponse(BaseModel):
    id: str
    version_number: int
    workflow_status: str
    snapshot_sha256: str
    change_summary: str | None
    created_at: str


class ReportExportJobResponse(BaseModel):
    id: str
    version_number: int
    export_format: str
    visual_style: str
    status: str
    filename: str
    sha256_checksum: str | None
    file_size_bytes: int
    error_message: str | None
    exported_at: str


class ReportSummaryResponse(BaseModel):
    id: str
    parent_report_id: str | None
    report_number: str
    template_key: str
    title: str
    subtitle: str | None
    workflow_status: WorkflowStatus
    version_number: int
    classification: Classification
    confidence: int
    epistemic_label: EpistemicLabel
    source_context_type: SourceContextType
    source_context_id: str | None
    is_preserved: bool
    evidence_count: int = 0
    export_count: int = 0
    created_at: str
    updated_at: str


class ReportDetailResponse(ReportSummaryResponse):
    handling_note: str | None
    reporting_period_start: str | None
    reporting_period_end: str | None
    review_notes: str | None
    reviewed_at: str | None
    approved_at: str | None
    retention_hold_reason: str | None
    sections: list[dict[str, object]]
    detection_artifacts: list[dict[str, object]]
    visuals_config: dict[str, object]
    evidence_links: list[ReportEvidenceResponse]
    versions: list[ReportVersionResponse]
    export_jobs: list[ReportExportJobResponse]
    visuals_data: dict[str, object]


class ReportCounts(BaseModel):
    total: int
    draft: int
    reviewed: int
    approved: int
    superseded: int
    total_exports: int


class ReportListResponse(BaseModel):
    items: list[ReportSummaryResponse]
    total: int
    limit: int
    offset: int
    counts: ReportCounts
