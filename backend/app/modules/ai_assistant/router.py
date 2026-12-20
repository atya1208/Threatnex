from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import AIAssistantRun, AIProviderConfig, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.ai_assistant.schemas import (
    AIAssistantRunResponse,
    AIProviderConfigResponse,
    AIProviderHealthResponse,
    AIProviderUpdateRequest,
    AIRunRequest,
    AIRunReviewRequest,
    SendToReportRequest,
    SendToReportResponse,
)
from app.modules.ai_assistant.service import (
    check_provider_health,
    ensure_starter_providers,
    review_ai_run,
    run_ai_assistant_task,
    send_run_to_draft_report,
    update_provider_config,
)
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.enrichment.adapter_base import is_secret_configured
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/ai-assistant", tags=["AI Research Assistant & Local AI"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(db, user.organization_id, actor_user_id=user.id, actor_role=user.role)


def _provider_to_response(row: AIProviderConfig) -> AIProviderConfigResponse:
    return AIProviderConfigResponse(
        id=row.id,
        provider_key=row.provider_key,  # type: ignore[arg-type]
        display_name=row.display_name,
        execution_mode=row.execution_mode,  # type: ignore[arg-type]
        base_url=row.base_url,
        default_model=row.default_model,
        auth_mode=row.auth_mode,  # type: ignore[arg-type]
        secret_env_var_name=row.secret_env_var_name,
        secret_configured=is_secret_configured(row.auth_mode, row.secret_env_var_name),
        is_enabled=row.is_enabled,
        is_default=row.is_default,
        timeout_seconds=row.timeout_seconds,
        max_input_chars=row.max_input_chars,
        max_output_tokens=row.max_output_tokens,
        allow_confidential_tlp=row.allow_confidential_tlp,
        privacy_notice=row.privacy_notice,
        last_health_status=row.last_health_status,  # type: ignore[arg-type]
        last_health_checked_at=row.last_health_checked_at,
        last_error_summary=row.last_error_summary,
        updated_at=row.updated_at,
    )


def _run_to_response(row: AIAssistantRun) -> AIAssistantRunResponse:
    return AIAssistantRunResponse(
        id=row.id,
        task_type=row.task_type,  # type: ignore[arg-type]
        provider_key=row.provider_key,
        execution_mode=row.execution_mode,  # type: ignore[arg-type]
        model_used=row.model_used,
        source_entity_type=row.source_entity_type,  # type: ignore[arg-type]
        source_entity_id=row.source_entity_id,
        source_citations=row.source_citations or [],
        input_classification=row.input_classification,  # type: ignore[arg-type]
        input_sha256=row.input_sha256,
        input_preview=row.input_preview,
        input_char_count=row.input_char_count,
        external_data_confirmed=row.external_data_confirmed,
        status=row.status,  # type: ignore[arg-type]
        output_text=row.output_text,
        structured_output=row.structured_output or {},
        epistemic_label=row.epistemic_label,  # type: ignore[arg-type]
        is_ai_generated=row.is_ai_generated,
        review_status=row.review_status,  # type: ignore[arg-type]
        reviewed_by_user_id=row.reviewed_by_user_id,
        reviewed_at=row.reviewed_at,
        review_notes=row.review_notes,
        duration_ms=row.duration_ms,
        error_message=row.error_message,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


@router.get("/providers", response_model=list[AIProviderConfigResponse])
def list_ai_providers(
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[AIProviderConfigResponse]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    rows = ensure_starter_providers(db, user.organization_id)
    db.commit()
    return [_provider_to_response(r) for r in rows]


@router.patch("/providers/{provider_key}", response_model=AIProviderConfigResponse)
def patch_ai_provider(
    provider_key: str,
    payload: AIProviderUpdateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.AUDIT_READ, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> AIProviderConfigResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = update_provider_config(
        db,
        org_id=user.organization_id,
        actor_user_id=user.id,
        provider_key=provider_key,
        payload=payload,
    )
    return _provider_to_response(row)


@router.post("/providers/{provider_key}/health", response_model=AIProviderHealthResponse)
def post_provider_health(
    provider_key: str,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> AIProviderHealthResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    hs, msg, models, checked_at = check_provider_health(
        db,
        org_id=user.organization_id,
        actor_user_id=user.id,
        provider_key=provider_key,
    )
    return AIProviderHealthResponse(
        provider_key=provider_key,  # type: ignore[arg-type]
        health_status=hs,  # type: ignore[arg-type]
        checked_at=checked_at,
        message=msg,
        models_detected=models,
    )


@router.post("/run", response_model=AIAssistantRunResponse)
def post_ai_run(
    payload: AIRunRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> AIAssistantRunResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    run = run_ai_assistant_task(
        db,
        org_id=user.organization_id,
        actor_user_id=user.id,
        payload=payload,
    )
    return _run_to_response(run)


@router.get("/runs", response_model=list[AIAssistantRunResponse])
def list_ai_runs(
    review_status: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=30, ge=1, le=100),
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[AIAssistantRunResponse]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    q = select(AIAssistantRun).where(AIAssistantRun.organization_id == user.organization_id)
    if review_status and review_status.strip():
        q = q.where(AIAssistantRun.review_status == review_status.strip())
    rows = list(
        db.execute(q.order_by(AIAssistantRun.created_at.desc()).limit(limit)).scalars().all()
    )
    return [_run_to_response(r) for r in rows]


@router.get("/runs/{run_id}", response_model=AIAssistantRunResponse)
def get_ai_run(
    run_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> AIAssistantRunResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = db.execute(
        select(AIAssistantRun)
        .where(AIAssistantRun.id == run_id)
        .where(AIAssistantRun.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="AI assistant run not found.")
    return _run_to_response(row)


@router.patch("/runs/{run_id}/review", response_model=AIAssistantRunResponse)
def patch_review_ai_run(
    run_id: UUID,
    payload: AIRunReviewRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> AIAssistantRunResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = review_ai_run(
        db,
        org_id=user.organization_id,
        actor_user_id=user.id,
        run_id=run_id,
        payload=payload,
    )
    return _run_to_response(row)


@router.post("/runs/{run_id}/send-to-report", response_model=SendToReportResponse)
def post_send_to_report(
    run_id: UUID,
    payload: SendToReportRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> SendToReportResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    report_id, section_id, heading = send_run_to_draft_report(
        db,
        org_id=user.organization_id,
        actor_user_id=user.id,
        run_id=run_id,
        payload=payload,
    )
    return SendToReportResponse(
        run_id=run_id,
        report_id=report_id,
        section_id=section_id,
        section_heading=heading,
    )
