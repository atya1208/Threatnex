from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.modules.enrichment.adapter_base import validate_secret_env_var_name

ProviderKey = Literal[
    "offline_deterministic",
    "ollama_local",
    "llamacpp_local",
    "openai_compatible_local",
    "external_openai_compatible",
]

ModelRegistryProviderType = Literal[
    "offline_deterministic",
    "ollama_local",
    "llamacpp_local",
    "openai_compatible_local",
    "external",
]

ExecutionMode = Literal["offline_local", "local_loopback", "external_api"]

AuthMode = Literal["none", "bearer_env"]

HealthStatus = Literal["healthy", "unavailable", "disabled", "misconfigured", "unknown"]

TaskType = Literal[
    "explain_context",
    "summarize_intel",
    "extract_iocs",
    "draft_attack_mapping",
    "draft_report_section",
]

SourceEntityType = Literal[
    "none",
    "intel_item",
    "certin_advisory",
    "ioc",
    "threat_actor",
    "malware",
    "campaign",
    "vulnerability",
    "hunt_case",
    "report",
]

Classification = Literal[
    "tlp_clear",
    "tlp_green",
    "tlp_amber",
    "tlp_amber_strict",
    "tlp_red",
    "unclassified",
]

RunStatus = Literal[
    "completed",
    "fallback_offline",
    "unavailable",
    "disabled",
    "privacy_blocked",
    "error",
]

ReviewStatus = Literal["draft_unreviewed", "accepted_as_assessment", "rejected"]

EpistemicLabel = Literal["hypothesis", "analyst_assessment"]

AI_SAFETY_NOTICE = (
    "AI outputs are drafts and hypotheses — not verified intelligence. "
    "Core THREATNEX workflows run without AI. Analyst review is required before "
    "finalizing any report."
)


class AIProviderConfigResponse(BaseModel):
    id: UUID
    provider_key: ProviderKey
    display_name: str
    execution_mode: ExecutionMode
    base_url: str | None
    default_model: str | None
    auth_mode: AuthMode
    secret_env_var_name: str | None
    secret_configured: bool
    is_enabled: bool
    is_default: bool
    timeout_seconds: int
    max_input_chars: int
    max_output_tokens: int
    allow_confidential_tlp: bool
    privacy_notice: str | None
    last_health_status: HealthStatus
    last_health_checked_at: datetime | None
    last_error_summary: str | None
    updated_at: datetime


class AIProviderUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    display_name: str | None = Field(default=None, min_length=1, max_length=120)
    base_url: str | None = Field(default=None, max_length=500)
    default_model: str | None = Field(default=None, max_length=128)
    auth_mode: AuthMode | None = None
    secret_env_var_name: str | None = Field(default=None, max_length=128)
    is_enabled: bool | None = None
    is_default: bool | None = None
    timeout_seconds: int | None = Field(default=None, ge=1, le=120)
    max_input_chars: int | None = Field(default=None, ge=500, le=32000)
    max_output_tokens: int | None = Field(default=None, ge=64, le=4096)
    allow_confidential_tlp: bool | None = None
    privacy_notice: str | None = Field(default=None, max_length=1000)

    @field_validator("secret_env_var_name")
    @classmethod
    def _check_env_var(cls, value: str | None) -> str | None:
        return validate_secret_env_var_name(value)

    @field_validator("display_name")
    @classmethod
    def _check_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("display_name cannot be blank.")
        return cleaned


class AIProviderHealthResponse(BaseModel):
    provider_key: ProviderKey
    health_status: HealthStatus
    checked_at: datetime
    message: str
    models_detected: list[str] = Field(default_factory=list)


class AIRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task_type: TaskType
    provider_key: ProviderKey | None = None
    input_text: str = Field(default="", max_length=32000)
    source_entity_type: SourceEntityType = "none"
    source_entity_id: str | None = Field(default=None, max_length=64)
    input_classification: Classification | None = None
    confirm_external_data: bool = False
    external_consent: bool | None = None
    copilot_mode: str = "plain_english_briefing"
    fallback_to_offline: bool = False


class AIAssistantRunResponse(BaseModel):
    id: UUID
    task_type: TaskType
    provider_key: str
    execution_mode: ExecutionMode
    model_used: str | None
    source_entity_type: SourceEntityType
    source_entity_id: UUID | None
    source_citations: list[dict[str, object]]
    input_classification: Classification
    input_sha256: str
    input_preview: str | None
    input_char_count: int
    external_data_confirmed: bool
    status: RunStatus
    output_text: str | None
    structured_output: dict[str, object]
    epistemic_label: EpistemicLabel
    is_ai_generated: bool
    review_status: ReviewStatus
    reviewed_by_user_id: UUID | None
    reviewed_at: datetime | None
    review_notes: str | None
    duration_ms: int
    prompt_version: str | None = None
    latency_ms: int | None = None
    token_usage_json: dict[str, object] | None = None
    fallback_reason: str | None = None
    redaction_summary: dict[str, object] | None = None
    evidence_grounded: dict[str, object] | None = None
    cti_assessment: dict[str, object] | None = None
    copilot_output: dict[str, object] | None = None
    hunting_output: dict[str, object] | None = None
    error_message: str | None
    created_at: datetime
    updated_at: datetime


class AIRunReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    review_status: Literal["accepted_as_assessment", "rejected"]
    review_notes: str | None = Field(default=None, max_length=2000)


class SendToReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report_id: UUID
    section_heading: str | None = Field(default=None, max_length=180)


class SendToReportResponse(BaseModel):
    run_id: UUID
    report_id: UUID
    section_id: str
    section_heading: str


class ApplyCopilotToReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report_id: UUID | None = None
    fork_new_version: bool = False
    mode: str | None = Field(default=None, max_length=48)
    title: str | None = Field(default=None, max_length=240)


class ApplyCopilotToReportResponse(BaseModel):
    run_id: UUID
    report_id: UUID
    report_number: str
    version_number: int
    workflow_status: str
    forked: bool
    sections_added: int


class LinkToHuntRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hunt_case_id: UUID | None = None
    title: str | None = Field(default=None, max_length=240)


class LinkToHuntResponse(BaseModel):
    run_id: UUID
    hunt_case_id: UUID
    case_code: str
    status: str
    created: bool
    hypothesis_count: int
    draft_rule_count: int


class LocalRuntimeHealthItem(BaseModel):
    provider: str
    reachable: bool
    available_models: list[str] = Field(default_factory=list)
    latency_ms: int
    fallback_ready: bool
    error: str | None = None


class AIModelRegistryCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider_type: ModelRegistryProviderType
    model_name: str = Field(min_length=1, max_length=128)
    model_version: str | None = Field(default=None, max_length=64)
    license_name: str | None = Field(default=None, max_length=64)
    quantization: str | None = Field(default=None, max_length=32)
    is_local: bool = True
    enabled: bool = True
    notes: str | None = Field(default=None, max_length=1000)

    @field_validator("model_name")
    @classmethod
    def _clean_model_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("model_name cannot be blank.")
        return cleaned


class AIModelRegistryUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model_version: str | None = Field(default=None, max_length=64)
    license_name: str | None = Field(default=None, max_length=64)
    quantization: str | None = Field(default=None, max_length=32)
    is_local: bool | None = None
    enabled: bool | None = None
    notes: str | None = Field(default=None, max_length=1000)


class AIModelRegistryResponse(BaseModel):
    id: UUID
    provider_type: ModelRegistryProviderType
    model_name: str
    model_version: str | None
    license_name: str | None
    quantization: str | None
    is_local: bool
    enabled: bool
    notes: str | None
    created_at: datetime
    updated_at: datetime


class AIPrivacyPolicyResponse(BaseModel):
    local_only_mode: bool
    allow_amber_external: bool
    env_local_only_override: bool
    effective_local_only: bool
    updated_at: datetime | None = None


class AIPrivacyPolicyUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    local_only_mode: bool | None = None
    allow_amber_external: bool | None = None
