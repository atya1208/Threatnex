from __future__ import annotations

from collections import Counter
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, ConfigDict, Field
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
from app.modules.reports.briefing_export import (
    DEFAULT_ATTRIBUTION_CAVEAT,
    render_linear_bw_kill_chain_svg,
    render_plain_english_briefing_docx,
)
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
from app.modules.users.granular_rbac import can_access_record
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


@router.get("/templates/grouped")
def list_templates_grouped(
    _auth: tuple[UserSession, User] = Depends(require_permission(Permission.INTEL_READ)),  # noqa: B008
) -> dict[str, list[TemplateInfoResponse]]:
    """Return report templates grouped under the 4 standard CTI levels."""
    levels = ("Strategic", "Operational", "Tactical", "Technical")
    grouped: dict[str, list[TemplateInfoResponse]] = {lvl: [] for lvl in levels}
    for t in REPORT_TEMPLATES:
        bucket = t.category if t.category in grouped else "Operational"
        grouped[bucket].append(
            TemplateInfoResponse(
                key=t.key,
                name=t.name,
                category=t.category,
                description=t.description,
                recommended_contexts=list(t.recommended_contexts),
                default_visuals=dict(t.default_visuals),
                section_count=len(t.sections),
            )
        )
    return grouped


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


@router.delete("/{report_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_report(
    report_id: UUID,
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
    db.delete(report)
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="report.deleted",
        target_type="threat_report",
        target_id=str(report.id),
        details={"report_number": report.report_number, "title": report.title},
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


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


class PlainEnglishDocxExportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    geo_tier: str = Field(default="P1_INDIA", pattern="^(P1_INDIA|P2_NEIGHBOURS|P3_GLOBAL)$")
    include_amber: bool = False
    include_red: bool = False


class KillChainSvgExportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    steps: list[str] = Field(default_factory=list, max_length=8)


@router.post("/{report_id}/export-docx")
def post_report_plain_english_docx(
    report_id: UUID,
    payload: PlainEnglishDocxExportRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    """Export an unlocked, editable plain-English CTI briefing DOCX (read-only on approved)."""
    _sess, user = auth
    assert user.organization_id is not None
    if payload.include_red:
        raise HTTPException(
            status_code=403,
            detail="TLP:RED records are hard-blocked from briefing DOCX export.",
        )
    _bind_context(db, user)
    report = _get_org_report(db, user.organization_id, report_id)
    if not can_access_record(
        db,
        user,
        organization_id=user.organization_id,
        entity_type="threat_report",
        entity_id=report.id,
        owner_user_id=getattr(report, "author_user_id", None),
        visibility=str(getattr(report, "visibility", None) or "org_wide"),
        require_edit=False,
    ):
        raise HTTPException(status_code=404, detail="Report not found.")

    cls = str(getattr(report, "classification", "unclassified") or "unclassified").lower()
    if cls == "tlp_red":
        raise HTTPException(
            status_code=403,
            detail="TLP:RED reports are hard-blocked from briefing DOCX export.",
        )
    if cls in ("tlp_amber", "tlp_amber_strict") and not payload.include_amber:
        raise HTTPException(
            status_code=403,
            detail="Explicit consent (include_amber=true) is required for TLP:AMBER export.",
        )

    ev_rows = list(
        db.execute(
            select(ReportEvidenceLink)
            .where(ReportEvidenceLink.report_id == report.id)
            .order_by(ReportEvidenceLink.citation_key.asc())
        )
        .scalars()
        .all()
    )
    sections = list(getattr(report, "sections", None) or [])
    exec_summary = ""
    findings: list[str] = []
    gaps: list[str] = []
    actions: list[str] = []
    for sec in sections:
        if not isinstance(sec, dict) or not sec.get("enabled", True):
            continue
        heading = str(sec.get("heading") or sec.get("title") or "").lower()
        body = str(sec.get("body") or sec.get("content") or "").strip()
        if not body:
            continue
        if "summary" in heading and not exec_summary:
            exec_summary = body
        elif "gap" in heading:
            gaps.append(body)
        elif "recommend" in heading or "action" in heading:
            actions.append(body)
        else:
            findings.append(body)

    excluded_tlp = 0
    ev_refs: list[dict[str, object]] = []
    ioc_rows: list[dict[str, object]] = []
    for ev in ev_rows:
        ev_cls = str(getattr(ev, "classification", None) or cls).lower()
        if ev_cls == "tlp_red" or (
            ev_cls in ("tlp_amber", "tlp_amber_strict") and not payload.include_amber
        ):
            excluded_tlp += 1
            continue
        ev_type = str(getattr(ev, "entity_type", None) or "record")
        label = str(
            getattr(ev, "title_snapshot", None) or getattr(ev, "source_name_snapshot", None) or ""
        )
        ev_refs.append(
            {
                "citation_key": ev.citation_key,
                "source_type": ev_type,
                "label": label,
            }
        )
        if ev_type in ("ioc", "indicator"):
            ioc_rows.append(
                {
                    "type": "indicator",
                    "value": label,
                    "tlp": ev_cls.replace("_", ":").upper(),
                    "notes": f"Citation {ev.citation_key}",
                }
            )

    conf_val = int(getattr(report, "confidence", 50) or 50)
    conf_level = "high" if conf_val >= 75 else "medium" if conf_val >= 40 else "low"
    docx_bytes = render_plain_english_briefing_docx(
        title=report.title,
        report_number=report.report_number,
        classification=cls,
        geo_tier=payload.geo_tier,
        confidence_level=conf_level,
        executive_summary=exec_summary,
        key_findings=findings,
        evidence_refs=ev_refs,
        defanged_iocs=ioc_rows,
        attribution_caveat=getattr(report, "attribution_caveat", None)
        or DEFAULT_ATTRIBUTION_CAVEAT,
        intelligence_gaps=gaps or None,
        recommended_actions=actions or None,
    )
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="report.briefing_docx_exported",
        target_type="threat_report",
        target_id=str(report.id),
        details={
            "report_number": report.report_number,
            "geo_tier": payload.geo_tier,
            "excluded_tlp_count": excluded_tlp,
            "include_amber": payload.include_amber,
        },
    )
    db.commit()
    safe_num = "".join(c for c in report.report_number if c.isalnum() or c in "-_") or "briefing"
    return Response(
        content=docx_bytes,
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_num}-briefing.docx"',
            "X-Threatnex-Excluded-TLP": str(excluded_tlp),
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/{report_id}/kill-chain-svg")
def post_report_kill_chain_svg(
    report_id: UUID,
    payload: KillChainSvgExportRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> Response:
    """Export a high-contrast B/W linear process SVG for offline briefings (zero CDN links)."""
    _sess, user = auth
    assert user.organization_id is not None
    _bind_context(db, user)
    report = _get_org_report(db, user.organization_id, report_id)
    if not can_access_record(
        db,
        user,
        organization_id=user.organization_id,
        entity_type="threat_report",
        entity_id=report.id,
        owner_user_id=getattr(report, "author_user_id", None),
        visibility=str(getattr(report, "visibility", None) or "org_wide"),
        require_edit=False,
    ):
        raise HTTPException(status_code=404, detail="Report not found.")
    svg = render_linear_bw_kill_chain_svg(title=report.title, steps=payload.steps)
    safe_num = "".join(c for c in report.report_number if c.isalnum() or c in "-_") or "kill-chain"
    return Response(
        content=svg,
        media_type="image/svg+xml",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_num}-kill-chain.svg"',
            "X-Content-Type-Options": "nosniff",
        },
    )
