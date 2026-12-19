from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, field_validator

TaskStatus = Literal["todo", "in_progress", "blocked", "done"]
TaskPriority = Literal["low", "medium", "high", "critical"]
EpistemicLabel = Literal["observed_fact", "source_claim", "analyst_assessment", "hypothesis"]


def _validate_non_blank(value: str, *, field_name: str, max_length: int) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} cannot be blank.")
    if len(cleaned) > max_length:
        raise ValueError(f"{field_name} cannot exceed {max_length} characters.")
    return cleaned


class CreateTaskRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str
    description: str | None = None
    status: TaskStatus = "todo"
    priority: TaskPriority = "medium"
    due_at: datetime | None = None

    @field_validator("title")
    @classmethod
    def check_title(cls, value: str) -> str:
        return _validate_non_blank(value, field_name="title", max_length=200)

    @field_validator("description")
    @classmethod
    def check_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if len(cleaned) > 4000:
            raise ValueError("description cannot exceed 4000 characters.")
        return cleaned or None


class UpdateTaskRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = None
    description: str | None = None
    status: TaskStatus | None = None
    priority: TaskPriority | None = None
    due_at: datetime | None = None

    @field_validator("title")
    @classmethod
    def check_title(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_non_blank(value, field_name="title", max_length=200)

    @field_validator("description")
    @classmethod
    def check_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if len(cleaned) > 4000:
            raise ValueError("description cannot exceed 4000 characters.")
        return cleaned or None


class TaskResponse(BaseModel):
    id: str
    organization_id: str
    owner_user_id: str
    title: str
    description: str | None
    status: TaskStatus
    priority: TaskPriority
    due_at: str | None
    created_at: str
    updated_at: str


class TaskListResponse(BaseModel):
    items: list[TaskResponse]
    total: int
    limit: int
    offset: int


class CreateNoteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str
    content: str
    epistemic_label: EpistemicLabel = "observed_fact"
    task_id: UUID | None = None

    @field_validator("title")
    @classmethod
    def check_title(cls, value: str) -> str:
        return _validate_non_blank(value, field_name="title", max_length=200)

    @field_validator("content")
    @classmethod
    def check_content(cls, value: str) -> str:
        return _validate_non_blank(value, field_name="content", max_length=10000)


class NoteResponse(BaseModel):
    id: str
    organization_id: str
    author_user_id: str
    task_id: str | None
    title: str
    content: str
    epistemic_label: EpistemicLabel
    created_at: str
    updated_at: str


class NoteListResponse(BaseModel):
    items: list[NoteResponse]
    total: int
    limit: int
    offset: int
