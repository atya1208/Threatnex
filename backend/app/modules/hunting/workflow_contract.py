from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.db.models import User, UserSession
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/hunting/workflow", tags=["Hunt Workflow Contract v2"])

HuntStage = Literal[
    "hypothesis_framing",
    "scope_and_window",
    "collection_and_query",
    "telemetry_triage",
    "pivot_and_correlation",
    "evidence_pinning",
    "enrichment_verification",
    "judgment_and_confidence",
    "detection_and_handoff",
    "closure_and_retrospective",
]

HUNT_STAGES: tuple[HuntStage, ...] = (
    "hypothesis_framing",
    "scope_and_window",
    "collection_and_query",
    "telemetry_triage",
    "pivot_and_correlation",
    "evidence_pinning",
    "enrichment_verification",
    "judgment_and_confidence",
    "detection_and_handoff",
    "closure_and_retrospective",
)

STAGE_INDEX: dict[str, int] = {stage: idx for idx, stage in enumerate(HUNT_STAGES)}

ConfidenceTier = Literal["high", "medium", "low", "unassessed"]
TlpLevel = Literal["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"]


class StageTransitionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    from_stage: HuntStage
    to_stage: HuntStage
    actor_role: Literal["viewer", "analyst", "admin", "super_admin"] = "analyst"
    tlp: TlpLevel = "TLP:AMBER"
    external_share_requested: bool = False


class EdgeProvenancePayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_type: str = Field(min_length=1, max_length=64)
    source_ref: str = Field(min_length=1, max_length=255)
    observed_at: datetime | None = None
    recorded_at: datetime | None = None
    confidence: ConfidenceTier = "unassessed"
    defanged_indicator: str = Field(min_length=1, max_length=512)

    @model_validator(mode="after")
    def validate_provenance(self) -> EdgeProvenancePayload:
        if not self.source_type.strip() or not self.source_ref.strip():
            raise ValueError("source_type and source_ref must be non-empty.")
        if self.observed_at is None and self.recorded_at is None:
            raise ValueError("Either observed_at or recorded_at timestamp is required.")
        raw = self.defanged_indicator.strip().lower()
        if raw.startswith("http://") or raw.startswith("https://"):
            raise ValueError(
                "Indicator must be defanged (use hxxp://, hxxps://, [.], or [@])."
            )
        return self


def validate_stage_transition(payload: StageTransitionRequest) -> dict[str, Any]:
    if payload.actor_role == "viewer":
        raise PermissionError("Viewer role cannot transition hunt stages.")
    if payload.external_share_requested and payload.tlp == "TLP:RED":
        raise ValueError("TLP:RED hunt records are hard-blocked from external sharing.")

    src = STAGE_INDEX[payload.from_stage]
    dst = STAGE_INDEX[payload.to_stage]
    if dst == src:
        return {"allowed": True, "from_stage": payload.from_stage, "to_stage": payload.to_stage}
    if abs(dst - src) > 1:
        raise ValueError(
            f"Invalid jump from '{payload.from_stage}' to '{payload.to_stage}'. "
            "Move sequentially one stage at a time."
        )
    if payload.to_stage == "closure_and_retrospective" and payload.actor_role not in {
        "admin",
        "super_admin",
    }:
        raise PermissionError(
            "Closing a hunt at 'closure_and_retrospective' requires admin or super_admin approval."
        )
    return {
        "allowed": True,
        "from_stage": payload.from_stage,
        "to_stage": payload.to_stage,
        "tlp": payload.tlp,
    }


@router.get("/stages")
def get_hunt_workflow_stages(
    _auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
) -> dict[str, Any]:
    return {
        "total_stages": len(HUNT_STAGES),
        "stages": list(HUNT_STAGES),
        "confidence_tiers": ["high", "medium", "low", "unassessed"],
        "closure_requires_role": ["admin", "super_admin"],
        "tlp_red_external_share_blocked": True,
    }


@router.post("/validate-transition")
def post_validate_transition(
    payload: StageTransitionRequest,
    _auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
) -> dict[str, Any]:
    try:
        return validate_stage_transition(payload)
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from None


@router.post("/validate-edge-provenance")
def post_validate_edge_provenance(
    payload: EdgeProvenancePayload,
    _auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
) -> dict[str, Any]:
    return {
        "valid": True,
        "source_type": payload.source_type.strip(),
        "source_ref": payload.source_ref.strip(),
        "confidence": payload.confidence,
        "defanged_indicator": payload.defanged_indicator.strip(),
    }
