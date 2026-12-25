from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.modules.enrichment.adapter_base import validate_secret_env_var_name

AuthMode = Literal["none", "basic_env", "bearer_env"]
ExportEntityType = Literal[
    "indicator",
    "threat-actor",
    "malware",
    "campaign",
    "vulnerability",
    "relationship",
    "report",
]


class StixExportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entity_types: list[ExportEntityType] = Field(
        default_factory=lambda: [
            "indicator",
            "threat-actor",
            "malware",
            "campaign",
            "vulnerability",
            "relationship",
            "report",
        ]
    )
    limit_per_type: int = Field(default=100, ge=1, le=200)
    include_amber: bool = Field(
        default=False,
        description="Explicit consent required to include TLP:AMBER and TLP:AMBER+STRICT records.",
    )
    include_red: bool = Field(
        default=False,
        description="TLP:RED records are hard-blocked from STIX export (returns HTTP 403).",
    )


class StixImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    bundle: dict[str, Any]
    source_name: str = Field(default="STIX 2.1 Import", min_length=1, max_length=160)


class StixImportSummaryResponse(BaseModel):
    run_id: UUID
    bundle_id: str | None
    status: str
    objects_total: int
    objects_imported: int
    objects_skipped: int
    by_type_imported: dict[str, int]
    by_type_skipped: dict[str, int]


class TaxiiConnectionCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    api_root_url: str = Field(min_length=8, max_length=500)
    collection_id: str = Field(min_length=1, max_length=128)
    auth_mode: AuthMode = "none"
    secret_env_var_name: str | None = Field(default=None, max_length=128)
    is_enabled: bool = False
    poll_interval_minutes: int = Field(default=60, ge=15, le=10080)

    @field_validator("name", "collection_id")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank.")
        return cleaned

    @field_validator("secret_env_var_name")
    @classmethod
    def _check_env_var(cls, value: str | None) -> str | None:
        return validate_secret_env_var_name(value)


class TaxiiConnectionUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=120)
    api_root_url: str | None = Field(default=None, min_length=8, max_length=500)
    collection_id: str | None = Field(default=None, min_length=1, max_length=128)
    auth_mode: AuthMode | None = None
    secret_env_var_name: str | None = Field(default=None, max_length=128)
    is_enabled: bool | None = None
    poll_interval_minutes: int | None = Field(default=None, ge=15, le=10080)

    @field_validator("secret_env_var_name")
    @classmethod
    def _check_env_var(cls, value: str | None) -> str | None:
        return validate_secret_env_var_name(value)


class TaxiiConnectionResponse(BaseModel):
    id: UUID
    name: str
    api_root_url: str
    collection_id: str
    auth_mode: AuthMode
    secret_env_var_name: str | None
    secret_configured: bool
    is_enabled: bool
    poll_interval_minutes: int
    last_added_after: datetime | None
    last_status: str
    last_polled_at: datetime | None
    last_error_summary: str | None
    created_at: datetime
    updated_at: datetime


class StixExchangeRunResponse(BaseModel):
    id: UUID
    direction: str
    connection_id: UUID | None
    status: str
    objects_total: int
    objects_imported: int
    objects_skipped: int
    objects_exported: int
    bundle_id: str | None
    error_summary: str | None
    created_at: datetime
