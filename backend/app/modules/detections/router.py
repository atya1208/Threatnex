from __future__ import annotations

from typing import Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    Campaign,
    DetectionRule,
    HuntCase,
    MalwareFamily,
    ThreatActor,
    ThreatReport,
    User,
    UserSession,
    Vulnerability,
)
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.detections.schemas import (
    DetectionRuleCreateRequest,
    DetectionRuleResponse,
    DetectionRuleUpdateRequest,
    DetectionValidateRequest,
    DetectionValidationResponse,
    ValidationDiagnosticSchema,
)
from app.modules.detections.validator import (
    ALLOWED_EXPORT_EXTENSIONS,
    FORMAT_EXTENSIONS,
    sanitize_export_filename,
    validate_rule_report,
)
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/detections", tags=["Detection Engineering Workbench"])

_LINK_MODELS: dict[str, tuple[Any, bool]] = {
    "malware": (MalwareFamily, True),
    "campaign": (Campaign, True),
    "hunt_case": (HuntCase, False),
    "report": (ThreatReport, False),
    "threat_actor": (ThreatActor, True),
    "vulnerability": (Vulnerability, True),
}


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(db, user.organization_id, actor_user_id=user.id, actor_role=user.role)


def _to_diag_schemas(report: Any) -> list[ValidationDiagnosticSchema]:
    return [
        ValidationDiagnosticSchema(
            severity=d.severity,
            code=d.code,
            message=d.message,
            suggestion=d.suggestion,
            line=d.line,
            column=d.column,
        )
        for d in report.diagnostics
    ]


def _to_resp(row: DetectionRule) -> DetectionRuleResponse:
    report = validate_rule_report(row.rule_format, row.rule_content)
    diags = _to_diag_schemas(report)
    return DetectionRuleResponse(
        id=row.id,
        rule_code=row.rule_code,
        title=row.title,
        rule_format=row.rule_format,  # type: ignore[arg-type]
        rule_content=row.rule_content,
        severity=row.severity,  # type: ignore[arg-type]
        status=row.status,  # type: ignore[arg-type]
        epistemic_label=row.epistemic_label,  # type: ignore[arg-type]
        tlp=row.tlp,  # type: ignore[arg-type]
        mitre_technique_ids=list(row.mitre_technique_ids or []),
        linked_entity_type=row.linked_entity_type,  # type: ignore[arg-type]
        linked_entity_id=row.linked_entity_id,
        author_notes=row.author_notes,
        validation_status=report.status,
        validation_warnings=[d.message for d in report.diagnostics],
        validation_diagnostics=diags,
        created_by_user_id=row.created_by_user_id,
        reviewed_by_user_id=row.reviewed_by_user_id,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _verify_linked_entity(
    db: Session, org_id: UUID, linked_type: str, linked_id: UUID | None
) -> None:
    if linked_type == "none" or linked_id is None:
        return
    model_cls, hybrid = _LINK_MODELS[linked_type]
    q = select(model_cls).where(model_cls.id == linked_id)
    if hybrid:
        q = q.where(or_(model_cls.organization_id.is_(None), model_cls.organization_id == org_id))
    else:
        q = q.where(model_cls.organization_id == org_id)
    if db.execute(q).scalar_one_or_none() is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Linked {linked_type} record not found in organization.",
        )


@router.get("", response_model=list[DetectionRuleResponse])
def list_detection_rules(
    rule_format: str | None = Query(default=None, max_length=24),
    status_filter: str | None = Query(default=None, alias="status", max_length=24),
    linked_entity_type: str | None = Query(default=None, max_length=32),
    q: str | None = Query(default=None, max_length=120),
    limit: int = Query(default=50, ge=1, le=100),
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[DetectionRuleResponse]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    stmt = select(DetectionRule).where(DetectionRule.organization_id == user.organization_id)
    if rule_format and rule_format.strip():
        stmt = stmt.where(DetectionRule.rule_format == rule_format.strip())
    if status_filter and status_filter.strip():
        stmt = stmt.where(DetectionRule.status == status_filter.strip())
    if linked_entity_type and linked_entity_type.strip():
        stmt = stmt.where(DetectionRule.linked_entity_type == linked_entity_type.strip())
    if q and q.strip():
        like = f"%{q.strip()}%"
        stmt = stmt.where(or_(DetectionRule.rule_code.ilike(like), DetectionRule.title.ilike(like)))
    rows = list(
        db.execute(stmt.order_by(DetectionRule.updated_at.desc()).limit(limit)).scalars().all()
    )
    return [_to_resp(r) for r in rows]


@router.post("", response_model=DetectionRuleResponse, status_code=status.HTTP_201_CREATED)
def create_detection_rule(
    payload: DetectionRuleCreateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> DetectionRuleResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)

    dup = db.execute(
        select(DetectionRule)
        .where(DetectionRule.organization_id == user.organization_id)
        .where(DetectionRule.rule_code == payload.rule_code)
    ).scalar_one_or_none()
    if dup is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Detection rule code '{payload.rule_code}' already exists.",
        )

    _verify_linked_entity(
        db, user.organization_id, payload.linked_entity_type, payload.linked_entity_id
    )

    row = DetectionRule(
        id=uuid4(),
        organization_id=user.organization_id,
        rule_code=payload.rule_code,
        title=payload.title,
        rule_format=payload.rule_format,
        rule_content=payload.rule_content,
        severity=payload.severity,
        status=payload.status,
        epistemic_label=payload.epistemic_label,
        tlp=payload.tlp,
        mitre_technique_ids=payload.mitre_technique_ids,
        linked_entity_type=payload.linked_entity_type,
        linked_entity_id=payload.linked_entity_id if payload.linked_entity_type != "none" else None,
        author_notes=payload.author_notes,
        created_by_user_id=user.id,
    )
    db.add(row)
    db.flush()
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="detection.created",
        target_type="detection_rule",
        target_id=str(row.id),
        details={"rule_code": row.rule_code, "rule_format": row.rule_format},
    )
    db.commit()
    return _to_resp(row)


@router.post("/validate", response_model=DetectionValidationResponse)
def validate_detection_rule_draft(
    payload: DetectionValidateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ, enforce_csrf=True)
    ),
) -> DetectionValidationResponse:
    """Offline static structural validation (never executes rule content or stores drafts)."""
    _sess, _user = auth
    report = validate_rule_report(payload.rule_format, payload.rule_content)
    return DetectionValidationResponse(
        rule_format=payload.rule_format,
        status=report.status,
        parser_mode=report.parser_mode,
        limitation_note=report.limitation_note,
        diagnostics=_to_diag_schemas(report),
    )


@router.get("/{rule_id}", response_model=DetectionRuleResponse)
def get_detection_rule(
    rule_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> DetectionRuleResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = db.execute(
        select(DetectionRule)
        .where(DetectionRule.id == rule_id)
        .where(DetectionRule.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Detection rule not found.")
    return _to_resp(row)


@router.patch("/{rule_id}", response_model=DetectionRuleResponse)
def update_detection_rule(
    rule_id: UUID,
    payload: DetectionRuleUpdateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> DetectionRuleResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = db.execute(
        select(DetectionRule)
        .where(DetectionRule.id == rule_id)
        .where(DetectionRule.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Detection rule not found.")

    if payload.title is not None:
        row.title = payload.title.strip()
    if payload.rule_format is not None:
        row.rule_format = payload.rule_format
    if payload.rule_content is not None:
        row.rule_content = payload.rule_content
    if payload.severity is not None:
        row.severity = payload.severity
    if payload.status is not None:
        row.status = payload.status
        if payload.status in ("reviewed", "active"):
            row.reviewed_by_user_id = user.id
    if payload.epistemic_label is not None:
        row.epistemic_label = payload.epistemic_label
    if payload.tlp is not None:
        row.tlp = payload.tlp
    if payload.mitre_technique_ids is not None:
        row.mitre_technique_ids = payload.mitre_technique_ids
    if payload.linked_entity_type is not None:
        target_id = payload.linked_entity_id if payload.linked_entity_type != "none" else None
        _verify_linked_entity(db, user.organization_id, payload.linked_entity_type, target_id)
        row.linked_entity_type = payload.linked_entity_type
        row.linked_entity_id = target_id
    if payload.author_notes is not None:
        row.author_notes = payload.author_notes

    db.flush()
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="detection.updated",
        target_type="detection_rule",
        target_id=str(row.id),
        details={"rule_code": row.rule_code, "status": row.status},
    )
    db.commit()
    return _to_resp(row)


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_detection_rule(
    rule_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.AUDIT_READ, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = db.execute(
        select(DetectionRule)
        .where(DetectionRule.id == rule_id)
        .where(DetectionRule.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Detection rule not found.")
    db.delete(row)
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="detection.deleted",
        target_type="detection_rule",
        target_id=str(rule_id),
        details={"rule_code": row.rule_code},
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{rule_id}/export")
def export_detection_rule(
    rule_id: UUID,
    ext: str | None = Query(default=None, max_length=12),
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = db.execute(
        select(DetectionRule)
        .where(DetectionRule.id == rule_id)
        .where(DetectionRule.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Detection rule not found.")
    allowed_exts = ALLOWED_EXPORT_EXTENSIONS.get(row.rule_format, ("txt",))
    if ext is not None and ext.strip():
        requested = ext.strip().lower().lstrip(".")
        if requested not in allowed_exts:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=(
                    f"Invalid extension '.{requested}' for format '{row.rule_format}'. "
                    f"Allowed: {allowed_exts}."
                ),
            )
        chosen_ext = requested
    else:
        chosen_ext = FORMAT_EXTENSIONS.get(row.rule_format, "txt")
    safe_filename = sanitize_export_filename(row.rule_code, chosen_ext)
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="detection.exported",
        target_type="detection_rule",
        target_id=str(row.id),
        details={"rule_code": row.rule_code, "rule_format": row.rule_format, "ext": chosen_ext},
    )
    db.commit()
    return Response(
        content=row.rule_content,
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )
