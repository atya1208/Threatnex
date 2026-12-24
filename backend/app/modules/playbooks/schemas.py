from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

PlaybookCategory = Literal[
    "artifact_workflow",
    "incident_triage",
    "threat_hunting",
    "reporting",
]
PlaybookRunStatus = Literal["in_progress", "completed", "aborted"]


class PlaybookStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    step: int = Field(ge=1, le=50)
    action: str = Field(min_length=2, max_length=160)
    sources: list[str] = Field(default_factory=list, max_length=20)
    expected_outputs: list[str] = Field(default_factory=list, max_length=20)


class CreatePlaybookRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=3, max_length=240)
    artifact_type: str = Field(min_length=2, max_length=32)
    category: PlaybookCategory = "artifact_workflow"
    goal: str = Field(min_length=5, max_length=2000)
    steps: list[PlaybookStep] = Field(min_length=1, max_length=25)

    @field_validator("artifact_type")
    @classmethod
    def norm_artifact_type(cls, value: str) -> str:
        return value.strip().lower()


class PlaybookResponse(BaseModel):
    id: str
    organization_id: str
    playbook_code: str
    title: str
    artifact_type: str
    category: PlaybookCategory
    goal: str
    steps: list[PlaybookStep]
    is_preset: bool
    created_by_user_id: str | None
    created_at: datetime
    updated_at: datetime


class SeedPlaybooksResponse(BaseModel):
    created: int
    skipped_existing: int
    total_presets: int


class StartPlaybookRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_value: str = Field(min_length=2, max_length=255)
    notes: str | None = Field(default=None, max_length=4000)


class UpdatePlaybookRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: PlaybookRunStatus | None = None
    completed_steps: list[int] | None = Field(default=None, max_length=50)
    notes: str | None = Field(default=None, max_length=4000)


class PlaybookRunResponse(BaseModel):
    id: str
    organization_id: str
    playbook_id: str
    target_value: str
    status: PlaybookRunStatus
    completed_steps: list[int]
    notes: str | None
    started_by_user_id: str | None
    completed_at: datetime | None
    created_at: datetime
    updated_at: datetime
