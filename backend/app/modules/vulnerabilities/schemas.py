from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

VulnSeverity = Literal["critical", "high", "medium", "low", "info", "unknown"]
ExploitationStatus = Literal[
    "known_exploited", "poc_public", "suspected", "not_observed", "unknown"
]
RemediationStatus = Literal[
    "unpatched",
    "workaround_available",
    "patch_available",
    "mitigated",
    "accepted_risk",
    "not_applicable",
    "unknown",
]
EpistemicLabel = Literal["observed_fact", "source_claim", "analyst_assessment", "hypothesis"]
Classification = Literal[
    "tlp_clear", "tlp_green", "tlp_amber", "tlp_amber_strict", "tlp_red", "unclassified"
]
VulnLinkType = Literal[
    "certin_advisory",
    "intel_item",
    "campaign_link",
    "threat_actor_link",
    "malware_link",
    "ioc_link",
    "external_advisory",
    "analyst_note",
]
VulnSortOrder = Literal["updated_desc", "cvss_desc", "cve_asc"]


class VulnerabilityCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cve_id: str = Field(min_length=9, max_length=32)
    title: str = Field(min_length=1, max_length=240)
    description: str | None = Field(default=None, max_length=8000)
    severity: VulnSeverity = "unknown"
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: str | None = Field(default=None, max_length=128)
    cwe_ids: list[str] = Field(default_factory=list, max_length=40)
    affected_vendors: list[str] = Field(default_factory=list, max_length=50)
    affected_products: list[str] = Field(default_factory=list, max_length=100)
    exploitation_status: ExploitationStatus = "unknown"
    is_kev: bool = False
    kev_due_date: datetime | None = None
    remediation_status: RemediationStatus = "unknown"
    remediation_notes: str | None = Field(default=None, max_length=4000)
    source_name: str = Field(min_length=1, max_length=160)
    source_reference_url: str | None = Field(default=None, max_length=2048)
    published_at: datetime | None = None
    last_modified_at: datetime | None = None
    confidence: int = Field(default=50, ge=0, le=100)
    epistemic_label: EpistemicLabel = "source_claim"
    classification: Classification = "tlp_green"
    is_shared: bool = False


class VulnerabilityUpdateRequest(BaseModel):
    """Patchable fields; cve_id is intentionally immutable via extra='forbid'."""

    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=240)
    description: str | None = Field(default=None, max_length=8000)
    severity: VulnSeverity | None = None
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: str | None = Field(default=None, max_length=128)
    cwe_ids: list[str] | None = Field(default=None, max_length=40)
    affected_vendors: list[str] | None = Field(default=None, max_length=50)
    affected_products: list[str] | None = Field(default=None, max_length=100)
    exploitation_status: ExploitationStatus | None = None
    is_kev: bool | None = None
    kev_due_date: datetime | None = None
    remediation_status: RemediationStatus | None = None
    remediation_notes: str | None = Field(default=None, max_length=4000)
    source_reference_url: str | None = Field(default=None, max_length=2048)
    published_at: datetime | None = None
    last_modified_at: datetime | None = None
    confidence: int | None = Field(default=None, ge=0, le=100)
    epistemic_label: EpistemicLabel | None = None
    classification: Classification | None = None


class VulnerabilityLinkCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    link_type: VulnLinkType
    certin_advisory_id: str | None = None
    intelligence_item_id: str | None = None
    campaign_id: str | None = None
    threat_actor_id: str | None = None
    malware_id: str | None = None
    ioc_id: str | None = None
    source_name: str = Field(min_length=1, max_length=160)
    source_reference_url: str | None = Field(default=None, max_length=2048)
    summary: str = Field(min_length=1, max_length=4000)
    confidence: int = Field(default=50, ge=0, le=100)
    epistemic_label: EpistemicLabel = "source_claim"
    observed_at: datetime | None = None
    is_shared: bool = False


class SyncVulnerabilitiesRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    is_shared: bool = False


class SyncVulnerabilitiesResponse(BaseModel):
    cves_discovered: int
    vulnerabilities_created: int
    vulnerabilities_existing: int
    links_created: int
    links_skipped: int
    is_shared: bool


class VulnerabilityLinkResponse(BaseModel):
    id: str
    organization_id: str | None
    vulnerability_id: str
    link_type: VulnLinkType
    certin_advisory_id: str | None
    intelligence_item_id: str | None
    campaign_id: str | None
    threat_actor_id: str | None
    malware_id: str | None
    ioc_id: str | None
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


class VulnerabilityResponse(BaseModel):
    id: str
    organization_id: str | None
    is_shared: bool
    cve_id: str
    title: str
    description: str | None
    severity: VulnSeverity
    cvss_score: float | None
    cvss_vector: str | None
    cwe_ids: list[str]
    affected_vendors: list[str]
    affected_products: list[str]
    exploitation_status: ExploitationStatus
    is_kev: bool
    kev_due_date: str | None
    epss_score: float | None = None
    epss_percentile: float | None = None
    epss_date: str | None = None
    epss_updated_at: str | None = None
    remediation_status: RemediationStatus
    remediation_notes: str | None
    source_name: str
    source_reference_url: str | None
    published_at: str | None
    last_modified_at: str | None
    confidence: int
    epistemic_label: str
    classification: str
    link_count: int = 0
    created_at: str
    updated_at: str


class VulnerabilityDetailResponse(VulnerabilityResponse):
    links: list[VulnerabilityLinkResponse]
    has_evidence_links: bool
    limitations: list[str]


class VulnerabilityFacets(BaseModel):
    by_severity: dict[str, int]
    by_exploitation_status: dict[str, int]
    by_remediation_status: dict[str, int]
    kev_count: int
    total_links: int


class VulnerabilityListResponse(BaseModel):
    items: list[VulnerabilityResponse]
    total: int
    limit: int
    offset: int
    facets: VulnerabilityFacets
