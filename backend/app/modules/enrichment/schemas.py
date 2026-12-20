from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.modules.enrichment.adapter_base import validate_secret_env_var_name

EnrichmentProviderId = Literal[
    "dns_doh",
    "reverse_dns",
    "rdap",
    "asn_geo_cymru",
    "tls_ct_crtsh",
]
EnrichmentStatus = Literal[
    "ok",
    "no_data",
    "unsupported",
    "timeout",
    "rate_limited",
    "quota_exhausted",
    "provider_error",
    "partial",
    "error",
    "ssrf_blocked",
]
EnrichmentRunStatus = Literal["ok", "partial", "unavailable", "error"]


class ProviderCatalogItem(BaseModel):
    id: EnrichmentProviderId
    display_name: str
    supported_ioc_types: list[str]
    opsec_mode: str
    ttl_hours: int
    zero_key: bool
    endpoint_hint: str
    limitations: str


class ProviderCatalogResponse(BaseModel):
    providers: list[ProviderCatalogItem]


class EnrichIOCRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    providers: list[EnrichmentProviderId] | None = Field(default=None, max_length=5)
    force_refresh: bool = False
    confirm_public_lookup: bool = False


class EnrichmentRecordResponse(BaseModel):
    id: str
    ioc_id: str
    provider: EnrichmentProviderId
    lookup_target: str
    status: EnrichmentStatus
    summary: str | None
    normalized_data: dict[str, object]
    limitations: str | None
    epistemic_label: str
    http_status: int | None
    duration_ms: int
    queried_at: str
    expires_at: str | None
    is_stale: bool
    served_from_cache: bool = False


class EnrichmentRunResponse(BaseModel):
    id: str
    ioc_id: str
    ioc_type: str | None = None
    ioc_defanged_value: str | None = None
    providers_requested: list[str]
    status: EnrichmentRunStatus
    succeeded_count: int
    no_data_count: int
    unsupported_count: int
    failed_count: int
    duration_ms: int
    started_at: str
    finished_at: str | None


class EnrichIOCResponse(BaseModel):
    ioc_id: str
    ioc_type: str
    defanged_value: str
    run: EnrichmentRunResponse
    results: list[EnrichmentRecordResponse]
    has_unavailable_data: bool
    data_integrity_notice: str | None


class IOCEnrichmentDetailResponse(BaseModel):
    ioc_id: str
    ioc_type: str
    defanged_value: str
    latest_by_provider: list[EnrichmentRecordResponse]
    history: list[EnrichmentRecordResponse]
    has_unavailable_data: bool
    data_integrity_notice: str | None


class EnrichmentRunsListResponse(BaseModel):
    items: list[EnrichmentRunResponse]
    total: int
    limit: int
    offset: int


class ProviderConfigItem(BaseModel):
    adapter_key: str
    display_name: str
    category: str
    group: str
    official_endpoint: str
    capabilities: list[str]
    supported_types: list[str]
    auth_mode: str
    secret_env_var_name: str | None
    secret_configured: bool
    is_enabled: bool
    timeout_seconds: int
    max_retries: int
    quota_per_minute: int | None
    quota_per_day: int | None
    daily_requests_used: int
    quota_remaining: int | None
    attribution_notice: str | None
    terms_url: str | None
    privacy_classification: str
    requires_analyst_confirmation_for_confidential: bool
    opsec_notes: str | None
    limitations: str | None
    last_health_status: str
    last_health_checked_at: str | None
    last_error_summary: str | None


class ProviderConfigListResponse(BaseModel):
    items: list[ProviderConfigItem]
    total: int


class UpdateProviderConfigRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    is_enabled: bool | None = None
    timeout_seconds: int | None = Field(default=None, ge=1, le=30)
    max_retries: int | None = Field(default=None, ge=0, le=3)
    quota_per_minute: int | None = Field(default=None, ge=1, le=100000)
    quota_per_day: int | None = Field(default=None, ge=1, le=10000000)
    secret_env_var_name: str | None = Field(default=None, max_length=128)
    requires_analyst_confirmation_for_confidential: bool | None = None

    @field_validator("secret_env_var_name")
    @classmethod
    def check_env_var_name(cls, value: str | None) -> str | None:
        return validate_secret_env_var_name(value)


class ProviderHealthSnapshot(BaseModel):
    adapter_key: str
    display_name: str
    is_enabled: bool
    last_health_status: str
    secret_configured: bool


class ProviderHealthResponse(BaseModel):
    total_providers: int
    enabled_count: int
    healthy_count: int
    degraded_or_rate_limited: int
    disabled_count: int
    missing_key_count: int
    providers: list[ProviderHealthSnapshot]


class AdapterResultResponse(BaseModel):
    adapter_key: str
    lookup_target: str
    status: str
    summary: str | None
    normalized_data: dict[str, object]
    limitations: str | None
    epistemic_label: str
    http_status: int | None
    duration_ms: int


class VulnerabilityEnrichResponse(BaseModel):
    vulnerability_id: str
    cve_id: str
    epss_score: float | None
    epss_percentile: float | None
    epss_date: str | None
    is_kev: bool
    kev_due_date: str | None
    exploitation_status: str
    results: list[AdapterResultResponse]
