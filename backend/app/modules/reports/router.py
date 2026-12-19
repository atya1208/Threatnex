from __future__ import annotations

from collections import Counter
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    ReportEvidenceLink,
    ReportExportJob,
    ReportVersion,
    ThreatReport,
    User,
    UserSession,
)
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session, require_csrf
from app.modules.reports.schemas import (
    Classification,
    ReportCounts,
    ReportCreateRequest,
    ReportDetailResponse,
    ReportEvidenceCreateRequest,
    ReportEvidenceResponse,
    ReportExportJobResponse,
    ReportExportRequest,
    ReportForkRequest,
    ReportListResponse,
    ReportSummaryResponse,
    ReportUpdateRequest,
    ReportVersionResponse,
    ReportWorkflowRequest,
    SourceContextType,
    TemplateInfoResponse,
    WorkflowStatus,
)
from app.modules.reports.service import (
    _ensure_mutable,
    add_evidence_link,
    create_report,
    fork_report,
    generate_export,
    serialize_evidence_row,
    transition_workflow,
    update_report,
)
from app.modules.reports.templates import REPORT_TEMPLATES
from app.modules.reports.visuals import build_visuals_data
from app.modules.users.audit import record_audit_event
from app.modules.users.rbac import Permission, require_permission

router = APIRouter(prefix="/reports", tags=["Report Studio & Export"])


def _bind_context(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(
        db,
        user.organization_id,
        actor_user_id=user.id,
        actor_role=user.role,
    )


def _get_org_report(db: Session, org_id: UUID, report_id: UUID) -> ThreatReport:
    row = db.execute(
        select(ThreatReport)
        .where(ThreatReport.id == report_id)
        .where(ThreatReport.organization_id == org_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Report not found.")
    return row


def _to_summary(
    row: ThreatReport, *, evidence_count: int = 0, export_count: int = 0
) -> ReportSummaryResponse:
    return ReportSummaryResponse(
        id=str(row.id),
        parent_report_id=str(row.parent_report_id) if row.parent_report_id else None,
        report_number=row.report_number,
        template_key=row.template_key,
        title=row.title,
        subtitle=row.subtitle,
        workflow_status=row.workflow_status,  # type: ignore[arg-type]
        version_number=int(row.version_number),
        classification=row.classification,  # type: ignore[arg-type]
        confidence=int(row.confidence),
        epistemic_label=row.epistemic_label,  # type: ignore[arg-type]
        source_context_type=row.source_context_type,  # type: ignore[arg-type]
        source_context_id=str(row.source_context_id) if row.source_context_id else None,
        is_preserved=bool(row.is_preserved),
        evidence_count=evidence_count,
        export_count=export_count,
        created_at=row.created_at.isoformat(),
        updated_at=row.updated_at.isoformat(),
    )


@router.get("/templates", response_model=list[TemplateInfoResponse])
def list_templates(
    _auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
) -> list[TemplateInfoResponse]:
    return [
        TemplateInfoResponse(
            key=t.key,
            name=t.name,
            category=t.category,
            description=t.description,
            recommended_contexts=list(t.recommended_contexts),
            default_visuals=dict(t.default_visuals),
            section_count=len(t.sections),
        )
        for t in REPORT_TEMPLATES
    ]


@router.get("", response_model=ReportListResponse)
def list_reports(
    workflow_status: WorkflowStatus | None = Query(default=None),  # noqa: B008
    template_key: str | None = Query(default=None, max_length=64),
    classification: Classification | None = Query(default=None),  # noqa: B008
    source_context_type: SourceContextType | None = Query(default=None),  # noqa: B008
    search: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ReportListResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    org_id = user.organization_id

    all_rows = list(
        db.execute(
            select(ThreatReport)
            .where(ThreatReport.organization_id == org_id)
            .order_by(ThreatReport.updated_at.desc())
        )
        .scalars()
        .all()
    )
    all_ev = list(
        db.execute(select(ReportEvidenceLink).where(ReportEvidenceLink.organization_id == org_id))
        .scalars()
        .all()
    )
    all_exp = list(
        db.execute(select(ReportExportJob).where(ReportExportJob.organization_id == org_id))
        .scalars()
        .all()
    )
    ev_counts = Counter(e.report_id for e in all_ev)
    exp_counts = Counter(j.report_id for j in all_exp)
    status_counts = Counter(r.workflow_status for r in all_rows)

    q = search.strip().lower() if search else None
    filtered: list[ThreatReport] = []
    for r in all_rows:
        if workflow_status is not None and r.workflow_status != workflow_status:
            continue
        if template_key is not None and r.template_key != template_key:
            continue
        if classification is not None and r.classification != classification:
            continue
        if source_context_type is not None and r.source_context_type != source_context_type:
            continue
        if q:
            hay = f"{r.report_number} {r.title} {r.template_key}".lower()
            if q not in hay:
                continue
        filtered.append(r)

    page = filtered[offset : offset + limit]
    return ReportListResponse(
        items=[
            _to_summary(
                r,
                evidence_count=ev_counts.get(r.id, 0),
                export_count=exp_counts.get(r.id, 0),
            )
            for r in page
        ],
        total=len(filtered),
        limit=limit,
        offset=offset,
        counts=ReportCounts(
            total=len(all_rows),
            draft=status_counts.get("draft", 0),
            reviewed=status_counts.get("reviewed", 0),
            approved=status_counts.get("approved", 0),
            superseded=status_counts.get("superseded", 0),
            total_exports=len(all_exp),
        ),
    )


@router.post("", response_model=ReportSummaryResponse, status_code=status.HTTP_201_CREATED)
def post_report(
    payload: ReportCreateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ReportSummaryResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = create_report(
        db,
        org_id=user.organization_id,
        actor_user_id=user.id,
        payload=payload,
    )
    return _to_summary(row)


@router.get("/{report_id}", response_model=ReportDetailResponse)
def get_report_detail(
    report_id: UUID,
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ReportDetailResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = _get_org_report(db, user.organization_id, report_id)
    ev_rows = list(
        db.execute(
            select(ReportEvidenceLink)
            .where(ReportEvidenceLink.report_id == row.id)
            .order_by(ReportEvidenceLink.citation_key.asc())
        )
        .scalars()
        .all()
    )
    ver_rows = list(
        db.execute(
            select(ReportVersion)
            .where(ReportVersion.report_id == row.id)
            .order_by(ReportVersion.version_number.desc())
        )
        .scalars()
        .all()
    )
    exp_rows = list(
        db.execute(
            select(ReportExportJob)
            .where(ReportExportJob.report_id == row.id)
            .order_by(ReportExportJob.exported_at.desc())
        )
        .scalars()
        .all()
    )
    ev_serialized = [serialize_evidence_row(e) for e in ev_rows]
    vis_data = build_visuals_data(
        sections=list(row.sections or []),
        evidence_links=ev_serialized,
        visuals_config=dict(row.visuals_config or {}),
    )
    base = _to_summary(row, evidence_count=len(ev_rows), export_count=len(exp_rows))
    return ReportDetailResponse(
        **base.model_dump(),
        handling_note=row.handling_note,
        reporting_period_start=(
            row.reporting_period_start.isoformat() if row.reporting_period_start else None
        ),
        reporting_period_end=(
            row.reporting_period_end.isoformat() if row.reporting_period_end else None
        ),
        review_notes=row.review_notes,
        reviewed_at=row.reviewed_at.isoformat() if row.reviewed_at else None,
        approved_at=row.approved_at.isoformat() if row.approved_at else None,
        retention_hold_reason=row.retention_hold_reason,
        sections=list(row.sections or []),
        detection_artifacts=list(row.detection_artifacts or []),
        visuals_config=dict(row.visuals_config or {}),
        evidence_links=[ReportEvidenceResponse(**e) for e in ev_serialized],  # type: ignore[arg-type]
        versions=[
            ReportVersionResponse(
                id=str(v.id),
                version_number=int(v.version_number),
                workflow_status=v.workflow_status,
                snapshot_sha256=v.snapshot_sha256,
                change_summary=v.change_summary,
                created_at=v.created_at.isoformat(),
            )
            for v in ver_rows
        ],
        export_jobs=[
            ReportExportJobResponse(
                id=str(j.id),
                version_number=int(j.version_number),
                export_format=j.export_format,
                visual_style=j.visual_style,
                status=j.status,
                filename=j.filename,
                sha256_checksum=j.sha256_checksum,
                file_size_bytes=int(j.file_size_bytes),
                error_message=j.error_message,
                exported_at=j.exported_at.isoformat(),
            )
            for j in exp_rows
        ],
        visuals_data=vis_data,
    )


@router.patch("/{report_id}", response_model=ReportSummaryResponse)
def patch_report(
    report_id: UUID,
    payload: ReportUpdateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ReportSummaryResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = _get_org_report(db, user.organization_id, report_id)
    updated = update_report(db, report=row, actor_user_id=user.id, payload=payload)
    return _to_summary(updated)


@router.post(
    "/{report_id}/evidence",
    response_model=ReportEvidenceResponse,
    status_code=status.HTTP_201_CREATED,
)
def post_report_evidence(
    report_id: UUID,
    payload: ReportEvidenceCreateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ReportEvidenceResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    report = _get_org_report(db, user.organization_id, report_id)
    ev = add_evidence_link(db, report=report, actor_user_id=user.id, payload=payload)
    return ReportEvidenceResponse(**serialize_evidence_row(ev))  # type: ignore[arg-type]


@router.delete("/{report_id}/evidence/{link_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_report_evidence(
    report_id: UUID,
    link_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    report = _get_org_report(db, user.organization_id, report_id)
    _ensure_mutable(report)
    ev = db.execute(
        select(ReportEvidenceLink)
        .where(ReportEvidenceLink.id == link_id)
        .where(ReportEvidenceLink.report_id == report.id)
    ).scalar_one_or_none()
    if ev is None:
        raise HTTPException(status_code=404, detail="Evidence link not found.")
    db.delete(ev)
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="report.evidence_removed",
        target_type="threat_report",
        target_id=str(report.id),
        details={"citation_key": ev.citation_key},
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/{report_id}/workflow", response_model=ReportSummaryResponse)
def post_report_workflow(
    report_id: UUID,
    payload: ReportWorkflowRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ReportSummaryResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    report = _get_org_report(db, user.organization_id, report_id)
    updated = transition_workflow(
        db,
        report=report,
        actor_user_id=user.id,
        actor_role=user.role,
        payload=payload,
    )
    return _to_summary(updated)


@router.post(
    "/{report_id}/fork",
    response_model=ReportSummaryResponse,
    status_code=status.HTTP_201_CREATED,
)
def post_report_fork(
    report_id: UUID,
    payload: ReportForkRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ReportSummaryResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    report = _get_org_report(db, user.organization_id, report_id)
    forked = fork_report(db, report=report, actor_user_id=user.id, payload=payload)
    return _to_summary(forked)


@router.get("/{report_id}/preview")
def get_report_preview(
    report_id: UUID,
    auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, object]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    row = _get_org_report(db, user.organization_id, report_id)
    ev_rows = list(
        db.execute(
            select(ReportEvidenceLink)
            .where(ReportEvidenceLink.report_id == row.id)
            .order_by(ReportEvidenceLink.citation_key.asc())
        )
        .scalars()
        .all()
    )
    ev_serialized = [serialize_evidence_row(e) for e in ev_rows]
    return {
        "report_number": row.report_number,
        "version_number": int(row.version_number),
        "workflow_status": row.workflow_status,
        "classification": row.classification,
        "title": row.title,
        "sections": [s for s in (row.sections or []) if s.get("enabled", True)],
        "detection_artifacts": list(row.detection_artifacts or []),
        "evidence_links": ev_serialized,
        "visuals_data": build_visuals_data(
            sections=list(row.sections or []),
            evidence_links=ev_serialized,
            visuals_config=dict(row.visuals_config or {}),
        ),
    }


@router.post("/{report_id}/export")
def post_report_export(
    report_id: UUID,
    payload: ReportExportRequest,
    auth: tuple[UserSession, User] = Depends(require_csrf),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    _sess, user = auth
    if user.organization_id is None:
        raise HTTPException(status_code=403, detail="Organization context required.")
    _bind_context(db, user)
    report = _get_org_report(db, user.organization_id, report_id)
    ev_rows = list(
        db.execute(
            select(ReportEvidenceLink)
            .where(ReportEvidenceLink.report_id == report.id)
            .order_by(ReportEvidenceLink.citation_key.asc())
        )
        .scalars()
        .all()
    )
    content, filename, media_type, job = generate_export(
        db,
        report=report,
        evidence_rows=ev_rows,
        actor_user_id=user.id,
        actor_role=user.role,
        export_format=payload.format,
        visual_style=payload.visual_style,
    )
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "X-Export-SHA256": job.sha256_checksum or "",
        "X-Content-Type-Options": "nosniff",
    }
    if payload.format == "html":
        headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'unsafe-inline'; img-src data:;"
        )
    return Response(content=content, media_type=media_type, headers=headers)
