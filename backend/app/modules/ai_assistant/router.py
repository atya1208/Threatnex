from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.models import AIAssistantRun, AIModelRegistry, AIProviderConfig, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.ai_assistant.chat_router import chat_router
from app.modules.ai_assistant.copilot import apply_copilot_to_report
from app.modules.ai_assistant.hunting_builder import link_run_to_hunt_case
from app.modules.ai_assistant.providers import check_local_runtime_health
from app.modules.ai_assistant.schemas import (
    AIAssistantRunResponse,
    AIModelRegistryCreateRequest,
    AIModelRegistryResponse,
    AIModelRegistryUpdateRequest,
    AIPrivacyPolicyResponse,
    AIPrivacyPolicyUpdateRequest,
    AIProviderConfigResponse,
    AIProviderHealthResponse,
    AIProviderUpdateRequest,
    AIRunRequest,
    AIRunReviewRequest,
    ApplyCopilotToReportRequest,
    ApplyCopilotToReportResponse,
    LinkToHuntRequest,
    LinkToHuntResponse,
    LocalRuntimeHealthItem,
    SendToReportRequest,
    SendToReportResponse,
)
from app.modules.ai_assistant.service import (
    check_provider_health,
    ensure_starter_providers,
    get_or_create_privacy_policy,
    is_env_local_only_enabled,
    review_ai_run,
    run_ai_assistant_task,
    send_run_to_draft_report,
    update_privacy_policy,
    update_provider_config,
)
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.enrichment.adapter_base import is_secret_configured
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/ai-assistant", tags=["AI Research Assistant & Local AI"])
router.include_router(chat_router)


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
        prompt_version=row.prompt_version,
        latency_ms=row.latency_ms,
        token_usage_json=row.token_usage_json,
        fallback_reason=row.fallback_reason,
        redaction_summary=(
            row.structured_output.get("redaction_summary")  # type: ignore[arg-type]
            if isinstance(row.structured_output, dict)
            and isinstance(row.structured_output.get("redaction_summary"), dict)
            else None
        ),
        evidence_grounded=(
            row.structured_output.get("evidence_grounded")  # type: ignore[arg-type]
            if isinstance(row.structured_output, dict)
            and isinstance(row.structured_output.get("evidence_grounded"), dict)
            else None
        ),
        cti_assessment=(
            row.structured_output.get("cti_assessment")  # type: ignore[arg-type]
            if isinstance(row.structured_output, dict)
            and isinstance(row.structured_output.get("cti_assessment"), dict)
            else None
        ),
        copilot_output=(
            row.structured_output.get("copilot_output")  # type: ignore[arg-type]
            if isinstance(row.structured_output, dict)
            and isinstance(row.structured_output.get("copilot_output"), dict)
            else None
        ),
        hunting_output=(
            row.structured_output.get("hunting_output")  # type: ignore[arg-type]
            if isinstance(row.structured_output, dict)
            and isinstance(row.structured_output.get("hunting_output"), dict)
            else None
        ),
        error_message=row.error_message,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _model_to_response(row: AIModelRegistry) -> AIModelRegistryResponse:
    return AIModelRegistryResponse(
        id=row.id,
        provider_type=row.provider_type,  # type: ignore[arg-type]
        model_name=row.model_name,
        model_version=row.model_version,
        license_name=row.license_name,
        quantization=row.quantization,
        is_local=row.is_local,
        enabled=row.enabled,
        notes=row.notes,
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
        actor_user=user,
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


@router.post("/runs/{run_id}/apply-to-report", response_model=ApplyCopilotToReportResponse)
def post_apply_copilot_to_report(
    run_id: UUID,
    payload: ApplyCopilotToReportRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ApplyCopilotToReportResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    run = db.execute(
        select(AIAssistantRun)
        .where(AIAssistantRun.id == run_id)
        .where(AIAssistantRun.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if run is None:
        raise HTTPException(status_code=404, detail="AI assistant run not found.")
    report, forked, sections_added = apply_copilot_to_report(
        db,
        org_id=user.organization_id,
        actor_user=user,
        run=run,
        report_id=payload.report_id,
        fork_new_version=payload.fork_new_version,
        mode=payload.mode,
        title=payload.title,
    )
    return ApplyCopilotToReportResponse(
        run_id=run.id,
        report_id=report.id,
        report_number=report.report_number,
        version_number=report.version_number,
        workflow_status=report.workflow_status,
        forked=forked,
        sections_added=sections_added,
    )


@router.post("/runs/{run_id}/link-to-hunt", response_model=LinkToHuntResponse)
def post_link_to_hunt(
    run_id: UUID,
    payload: LinkToHuntRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> LinkToHuntResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    run = db.execute(
        select(AIAssistantRun)
        .where(AIAssistantRun.id == run_id)
        .where(AIAssistantRun.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if run is None:
        raise HTTPException(status_code=404, detail="AI assistant run not found.")
    case, created, hyp_count, draft_count = link_run_to_hunt_case(
        db,
        org_id=user.organization_id,
        actor_user=user,
        run=run,
        hunt_case_id=payload.hunt_case_id,
        title=payload.title,
    )
    return LinkToHuntResponse(
        run_id=run.id,
        hunt_case_id=case.id,
        case_code=case.case_code,
        status=case.status,
        created=created,
        hypothesis_count=hyp_count,
        draft_rule_count=draft_count,
    )


@router.get("/health", response_model=list[LocalRuntimeHealthItem])
def get_local_runtimes_health(
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[LocalRuntimeHealthItem]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    providers = ensure_starter_providers(db, user.organization_id)
    base_by_key = {p.provider_key: p.base_url for p in providers}
    items: list[LocalRuntimeHealthItem] = []
    for key in (
        "offline_deterministic",
        "ollama_local",
        "llamacpp_local",
        "openai_compatible_local",
    ):
        res = check_local_runtime_health(
            provider=key,
            base_url=base_by_key.get(key),
            timeout_seconds=3.0,
        )
        items.append(LocalRuntimeHealthItem(**res))  # type: ignore[arg-type]
    return items


@router.get("/models", response_model=list[AIModelRegistryResponse])
def list_ai_models(
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[AIModelRegistryResponse]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    rows = list(
        db.execute(
            select(AIModelRegistry)
            .where(AIModelRegistry.organization_id == user.organization_id)
            .order_by(AIModelRegistry.provider_type.asc(), AIModelRegistry.model_name.asc())
        )
        .scalars()
        .all()
    )
    return [_model_to_response(r) for r in rows]


@router.post(
    "/models",
    response_model=AIModelRegistryResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_ai_model(
    payload: AIModelRegistryCreateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> AIModelRegistryResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    existing = db.execute(
        select(AIModelRegistry)
        .where(AIModelRegistry.organization_id == user.organization_id)
        .where(AIModelRegistry.provider_type == payload.provider_type)
        .where(AIModelRegistry.model_name == payload.model_name)
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A model entry with this provider_type and model_name already exists.",
        )
    row = AIModelRegistry(
        organization_id=user.organization_id,
        provider_type=payload.provider_type,
        model_name=payload.model_name,
        model_version=payload.model_version.strip() if payload.model_version else None,
        license_name=payload.license_name.strip() if payload.license_name else None,
        quantization=payload.quantization.strip() if payload.quantization else None,
        is_local=payload.is_local,
        enabled=payload.enabled,
        notes=payload.notes.strip() if payload.notes else None,
    )
    db.add(row)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A model entry with this provider_type and model_name already exists.",
        ) from exc
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="ai.model_registered",
        target_type="ai_model_registry",
        target_id=str(row.id),
        details={
            "provider_type": row.provider_type,
            "model_name": row.model_name,
            "is_local": row.is_local,
            "enabled": row.enabled,
        },
    )
    db.commit()
    return _model_to_response(row)


@router.patch("/models/{model_id}", response_model=AIModelRegistryResponse)
def update_ai_model(
    model_id: UUID,
    payload: AIModelRegistryUpdateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> AIModelRegistryResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = db.execute(
        select(AIModelRegistry)
        .where(AIModelRegistry.id == model_id)
        .where(AIModelRegistry.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Registered AI model not found.")
    if payload.model_version is not None:
        row.model_version = payload.model_version.strip() or None
    if payload.license_name is not None:
        row.license_name = payload.license_name.strip() or None
    if payload.quantization is not None:
        row.quantization = payload.quantization.strip() or None
    if payload.is_local is not None:
        row.is_local = payload.is_local
    if payload.enabled is not None:
        row.enabled = payload.enabled
    if payload.notes is not None:
        row.notes = payload.notes.strip() or None
    db.flush()
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="ai.model_updated",
        target_type="ai_model_registry",
        target_id=str(row.id),
        details={
            "provider_type": row.provider_type,
            "model_name": row.model_name,
            "enabled": row.enabled,
        },
    )
    db.commit()
    return _model_to_response(row)


@router.delete("/models/{model_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_ai_model(
    model_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.AUDIT_READ, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> None:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = db.execute(
        select(AIModelRegistry)
        .where(AIModelRegistry.id == model_id)
        .where(AIModelRegistry.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Registered AI model not found.")
    provider_type = row.provider_type
    model_name = row.model_name
    db.delete(row)
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="ai.model_deleted",
        target_type="ai_model_registry",
        target_id=str(model_id),
        details={"provider_type": provider_type, "model_name": model_name},
    )
    db.commit()


@router.get("/privacy-policy", response_model=AIPrivacyPolicyResponse)
def get_privacy_policy(
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> AIPrivacyPolicyResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    policy = get_or_create_privacy_policy(db, user.organization_id)
    db.commit()
    env_override = is_env_local_only_enabled()
    return AIPrivacyPolicyResponse(
        local_only_mode=policy.local_only_mode,
        allow_amber_external=policy.allow_amber_external,
        env_local_only_override=env_override,
        effective_local_only=bool(policy.local_only_mode or env_override),
        updated_at=policy.updated_at,
    )


@router.patch("/privacy-policy", response_model=AIPrivacyPolicyResponse)
def patch_privacy_policy(
    payload: AIPrivacyPolicyUpdateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.AUDIT_READ, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> AIPrivacyPolicyResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    policy = update_privacy_policy(
        db,
        org_id=user.organization_id,
        actor_user_id=user.id,
        payload=payload,
    )
    env_override = is_env_local_only_enabled()
    return AIPrivacyPolicyResponse(
        local_only_mode=policy.local_only_mode,
        allow_amber_external=policy.allow_amber_external,
        env_local_only_override=env_override,
        effective_local_only=bool(policy.local_only_mode or env_override),
        updated_at=policy.updated_at,
    )
