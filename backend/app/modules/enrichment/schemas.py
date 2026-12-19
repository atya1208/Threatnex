from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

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
