from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, field_validator

from app.modules.certin.parser import extract_cve_ids, normalize_advisory_id
from app.modules.security.ssrf import SSRFBlockedError, validate_outbound_url

AdvisoryType = Literal["vulnerability_note", "security_advisory", "alert", "guideline"]
AdvisorySeverity = Literal["critical", "high", "medium", "low", "info", "unknown"]
TriageStatus = Literal["new", "reviewing", "actionable", "mitigated", "archived"]
AdvisoryScope = Literal["org", "shared"]


def _check_non_blank(value: str, *, field_name: str, max_length: int) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} cannot be blank.")
    if len(cleaned) > max_length:
        raise ValueError(f"{field_name} cannot exceed {max_length} characters.")
    return cleaned


def _check_string_list(values: list[str], *, max_items: int = 30) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in values:
        cleaned = raw.strip()
        if cleaned and cleaned.lower() not in seen:
            seen.add(cleaned.lower())
            out.append(cleaned[:120])
            if len(out) >= max_items:
                break
    return out


class CreateCertInAdvisoryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    advisory_id: str
    advisory_type: AdvisoryType
    severity: AdvisorySeverity = "unknown"
    title: str
    summary: str | None = None
    affected_software: list[str] = []
    cve_ids: list[str] = []
    original_url: str
    published_at: datetime | None = None
    triage_status: TriageStatus = "new"
    scope: AdvisoryScope = "org"

    @field_validator("advisory_id")
    @classmethod
    def check_advisory_id(cls, value: str) -> str:
        cleaned = _check_non_blank(value, field_name="advisory_id", max_length=64)
        return normalize_advisory_id(cleaned)

    @field_validator("title")
    @classmethod
    def check_title(cls, value: str) -> str:
        return _check_non_blank(value, field_name="title", max_length=500)

    @field_validator("original_url")
    @classmethod
    def check_original_url(cls, value: str) -> str:
        cleaned = _check_non_blank(value, field_name="original_url", max_length=2048)
        try:
            validated = validate_outbound_url(cleaned, resolve_dns=False)
        except SSRFBlockedError as exc:
            raise ValueError(f"original_url rejected by SSRF guard: {exc}") from None
        return validated.url

    @field_validator("summary")
    @classmethod
    def check_summary(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if len(cleaned) > 4000:
            raise ValueError("summary cannot exceed 4000 characters.")
        return cleaned or None

    @field_validator("affected_software")
    @classmethod
    def check_software(cls, values: list[str]) -> list[str]:
        return _check_string_list(values)

    @field_validator("cve_ids")
    @classmethod
    def check_cves(cls, values: list[str]) -> list[str]:
        return extract_cve_ids(" ".join(values))


class UpdateCertInAdvisoryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    triage_status: TriageStatus | None = None
    severity: AdvisorySeverity | None = None
    affected_software: list[str] | None = None
    summary: str | None = None

    @field_validator("affected_software")
    @classmethod
    def check_software(cls, values: list[str] | None) -> list[str] | None:
        if values is None:
            return None
        return _check_string_list(values)

    @field_validator("summary")
    @classmethod
    def check_summary(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if len(cleaned) > 4000:
            raise ValueError("summary cannot exceed 4000 characters.")
        return cleaned or None


class CertInAdvisoryResponse(BaseModel):
    id: str
    organization_id: str | None
    scope: AdvisoryScope
    source_id: str | None
    intelligence_item_id: str | None
    advisory_id: str
    advisory_type: AdvisoryType
    severity: AdvisorySeverity
    title: str
    summary: str | None
    affected_software: list[str]
    cve_ids: list[str]
    original_url: str
    published_at: str | None
    collected_at: str
    epistemic_label: str
    triage_status: TriageStatus
    created_by_user_id: str | None
    created_at: str
    updated_at: str


class CertInSeverityCounts(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    unknown: int = 0


class CertInAdvisoryListResponse(BaseModel):
    items: list[CertInAdvisoryResponse]
    total: int
    limit: int
    offset: int
    severity_counts: CertInSeverityCounts


class CertInSyncResponse(BaseModel):
    scanned_items: int
    created: int
    skipped_existing: int
