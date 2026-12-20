from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.modules.detections.validator import normalize_mitre_ids

RuleFormat = Literal["yara", "sigma", "snort", "kql_hunt", "suricata"]
RuleSeverity = Literal["info", "low", "medium", "high", "critical"]
RuleStatus = Literal["draft", "reviewed", "active", "deprecated"]
RuleEpistemic = Literal["analyst_draft", "tested_detection"]
RuleTlp = Literal["tlp_clear", "tlp_green", "tlp_amber", "tlp_amber_strict", "tlp_red"]
LinkedEntityType = Literal[
    "none",
    "malware",
    "campaign",
    "hunt_case",
    "report",
    "threat_actor",
    "vulnerability",
]


class DetectionRuleCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_code: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=180)
    rule_format: RuleFormat
    rule_content: str = Field(min_length=1, max_length=32000)
    severity: RuleSeverity = "medium"
    status: RuleStatus = "draft"
    epistemic_label: RuleEpistemic = "analyst_draft"
    tlp: RuleTlp = "tlp_amber"
    mitre_technique_ids: list[str] = Field(default_factory=list, max_length=30)
    linked_entity_type: LinkedEntityType = "none"
    linked_entity_id: UUID | None = None
    author_notes: str | None = Field(default=None, max_length=4000)

    @field_validator("rule_code", "title", "rule_content")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Field cannot be blank.")
        return value.strip()

    @field_validator("mitre_technique_ids")
    @classmethod
    def _check_mitre(cls, value: list[str]) -> list[str]:
        return normalize_mitre_ids(value)


class DetectionRuleUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=180)
    rule_format: RuleFormat | None = None
    rule_content: str | None = Field(default=None, min_length=1, max_length=32000)
    severity: RuleSeverity | None = None
    status: RuleStatus | None = None
    epistemic_label: RuleEpistemic | None = None
    tlp: RuleTlp | None = None
    mitre_technique_ids: list[str] | None = Field(default=None, max_length=30)
    linked_entity_type: LinkedEntityType | None = None
    linked_entity_id: UUID | None = None
    author_notes: str | None = Field(default=None, max_length=4000)

    @field_validator("mitre_technique_ids")
    @classmethod
    def _check_mitre(cls, value: list[str] | None) -> list[str] | None:
        return None if value is None else normalize_mitre_ids(value)


class ValidationDiagnosticSchema(BaseModel):
    severity: Literal["error", "warning"]
    code: str
    message: str
    suggestion: str
    line: int | None = None
    column: int | None = None


class DetectionValidateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_format: RuleFormat
    rule_content: str = Field(max_length=32000)


class DetectionValidationResponse(BaseModel):
    rule_format: RuleFormat
    status: Literal["valid", "valid_with_warnings", "invalid"]
    parser_mode: str
    limitation_note: str
    diagnostics: list[ValidationDiagnosticSchema]


class DetectionRuleResponse(BaseModel):
    id: UUID
    rule_code: str
    title: str
    rule_format: RuleFormat
    rule_content: str
    severity: RuleSeverity
    status: RuleStatus
    epistemic_label: RuleEpistemic
    tlp: RuleTlp
    mitre_technique_ids: list[str]
    linked_entity_type: LinkedEntityType
    linked_entity_id: UUID | None
    author_notes: str | None
    validation_status: Literal["valid", "valid_with_warnings", "invalid"] = "valid"
    validation_warnings: list[str]
    validation_diagnostics: list[ValidationDiagnosticSchema] = Field(default_factory=list)
    created_by_user_id: UUID | None
    reviewed_by_user_id: UUID | None
    created_at: datetime
    updated_at: datetime
