from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import (
    ReportEvidenceLink,
    ReportExportJob,
    ReportVersion,
    ThreatReport,
)
from app.modules.reports.autopopulate import NOT_ESTABLISHED, assemble_from_context
from app.modules.reports.exporters import (
    export_report_docx,
    export_report_html,
    export_report_pdf,
)
from app.modules.reports.schemas import (
    ReportCreateRequest,
    ReportEvidenceCreateRequest,
    ReportForkRequest,
    ReportUpdateRequest,
    ReportWorkflowRequest,
)
from app.modules.reports.templates import get_template
from app.modules.security.ssrf import SSRFBlockedError, validate_outbound_url
from app.modules.users.audit import record_audit_event

_FILENAME_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def _clean_optional_url(raw: str | None) -> str | None:
    if not raw or not raw.strip():
        return None
    try:
        return validate_outbound_url(raw.strip(), resolve_dns=False).url
    except SSRFBlockedError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid reference_url_snapshot: {exc}",
        ) from None


def _parse_optional_uuid(raw: str | None, field_name: str) -> UUID | None:
    if not raw or not raw.strip():
        return None
    try:
        return UUID(raw.strip())
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid UUID for {field_name}.",
        ) from None


def _ensure_mutable(report: ThreatReport) -> None:
    if report.workflow_status in ("approved", "superseded"):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Approved reports are immutable — fork a new version first.",
        )


def _next_report_number(db: Session, org_id: UUID) -> str:
    year = datetime.now(UTC).year
    cnt = int(
        db.execute(
            select(func.count(ThreatReport.id)).where(ThreatReport.organization_id == org_id)
        ).scalar_one()
        or 0
    )
    return f"TNX-RPT-{year}-{cnt + 1:04d}"


def serialize_evidence_row(row: ReportEvidenceLink) -> dict[str, object]:
    return {
        "id": str(row.id),
        "citation_key": row.citation_key,
        "entity_type": row.entity_type,
        "title_snapshot": row.title_snapshot,
        "source_name_snapshot": row.source_name_snapshot,
        "reference_url_snapshot": row.reference_url_snapshot,
        "defanged_indicator_snapshot": row.defanged_indicator_snapshot,
        "observed_at_snapshot": (
            row.observed_at_snapshot.isoformat() if row.observed_at_snapshot else None
        ),
        "collected_at_snapshot": row.collected_at_snapshot.isoformat(),
        "epistemic_label": row.epistemic_label,
        "confidence": int(row.confidence),
        "excerpt": row.excerpt,
        "created_at": row.created_at.isoformat(),
    }


def _record_version_snapshot(
    db: Session,
    *,
    report: ThreatReport,
    evidence_rows: list[ReportEvidenceLink],
    actor_user_id: UUID,
    summary: str,
) -> ReportVersion:
    payload = {
        "report_number": report.report_number,
        "version_number": report.version_number,
        "workflow_status": report.workflow_status,
        "title": report.title,
        "classification": report.classification,
        "confidence": report.confidence,
        "sections": list(report.sections or []),
        "detection_artifacts": list(report.detection_artifacts or []),
        "visuals_config": dict(report.visuals_config or {}),
        "evidence_links": [serialize_evidence_row(e) for e in evidence_rows],
    }
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()
    existing = db.execute(
        select(ReportVersion)
        .where(ReportVersion.report_id == report.id)
        .where(ReportVersion.version_number == report.version_number)
    ).scalar_one_or_none()
    if existing is not None:
        existing.workflow_status = report.workflow_status
        existing.snapshot_payload = payload
        existing.snapshot_sha256 = digest
        existing.change_summary = summary
        return existing
    ver = ReportVersion(
        organization_id=report.organization_id,
        report_id=report.id,
        version_number=report.version_number,
        workflow_status=report.workflow_status,
        snapshot_payload=payload,
        snapshot_sha256=digest,
        recorded_by_user_id=actor_user_id,
        change_summary=summary,
    )
    db.add(ver)
    return ver


def create_report(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
    payload: ReportCreateRequest,
) -> ThreatReport:
    template = get_template(payload.template_key)
    if template is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unknown template_key '{payload.template_key}'.",
        )
    if (
        payload.reporting_period_start
        and payload.reporting_period_end
        and payload.reporting_period_end < payload.reporting_period_start
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="reporting_period_end must be on or after reporting_period_start.",
        )

    ctx_id = _parse_optional_uuid(payload.source_context_id, "source_context_id")
    fallback_title = payload.title.strip() if payload.title and payload.title.strip() else None
    title, sections, ev_specs = assemble_from_context(
        db,
        org_id=org_id,
        template=template,
        context_type=payload.source_context_type,
        context_id=ctx_id,
        fallback_title=fallback_title,
    )
    report_number = _next_report_number(db, org_id)
    now = datetime.now(UTC)

    report = ThreatReport(
        organization_id=org_id,
        report_number=report_number,
        template_key=template.key,
        title=title[:240],
        subtitle=payload.subtitle.strip() if payload.subtitle else None,
        workflow_status="draft",
        version_number=1,
        classification=payload.classification,
        handling_note=payload.handling_note.strip() if payload.handling_note else None,
        reporting_period_start=payload.reporting_period_start,
        reporting_period_end=payload.reporting_period_end,
        confidence=payload.confidence,
        epistemic_label=payload.epistemic_label,
        source_context_type=payload.source_context_type,
        source_context_id=ctx_id,
        sections=sections,
        detection_artifacts=[],
        visuals_config=dict(template.default_visuals),
        author_user_id=actor_user_id,
        created_at=now,
        updated_at=now,
    )
    db.add(report)
    db.flush()

    for spec in ev_specs:
        fk_col = spec.get("fk_col")
        fk_val = spec.get("fk_val")
        kwargs: dict[str, object] = {
            "organization_id": org_id,
            "report_id": report.id,
            "created_by_user_id": actor_user_id,
            "citation_key": spec["citation_key"],
            "entity_type": spec["entity_type"],
            "title_snapshot": spec["title_snapshot"],
            "source_name_snapshot": spec["source_name_snapshot"],
            "reference_url_snapshot": spec["reference_url_snapshot"],
            "defanged_indicator_snapshot": spec["defanged_indicator_snapshot"],
            "observed_at_snapshot": spec["observed_at_snapshot"],
            "collected_at_snapshot": spec["collected_at_snapshot"],
            "epistemic_label": spec["epistemic_label"],
            "confidence": spec["confidence"],
            "excerpt": spec["excerpt"],
        }
        if isinstance(fk_col, str) and fk_val is not None:
            kwargs[fk_col] = fk_val
        db.add(ReportEvidenceLink(**kwargs))

    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="report.created",
        target_type="threat_report",
        target_id=str(report.id),
        details={
            "report_number": report.report_number,
            "template_key": report.template_key,
            "source_context_type": report.source_context_type,
            "evidence_count": len(ev_specs),
        },
    )
    db.commit()
    return report


def update_report(
    db: Session,
    *,
    report: ThreatReport,
    actor_user_id: UUID,
    payload: ReportUpdateRequest,
) -> ThreatReport:
    _ensure_mutable(report)
    if payload.title is not None:
        cleaned = payload.title.strip()
        if not cleaned:
            raise HTTPException(status_code=422, detail="title must not be blank.")
        report.title = cleaned
    if payload.subtitle is not None:
        report.subtitle = payload.subtitle.strip() or None
    if payload.classification is not None:
        report.classification = payload.classification
    if payload.handling_note is not None:
        report.handling_note = payload.handling_note.strip() or None
    new_start = (
        payload.reporting_period_start
        if payload.reporting_period_start is not None
        else report.reporting_period_start
    )
    new_end = (
        payload.reporting_period_end
        if payload.reporting_period_end is not None
        else report.reporting_period_end
    )
    if new_start and new_end and new_end < new_start:
        raise HTTPException(
            status_code=422,
            detail="reporting_period_end must be on or after reporting_period_start.",
        )
    report.reporting_period_start = new_start
    report.reporting_period_end = new_end
    if payload.confidence is not None:
        report.confidence = payload.confidence
    if payload.epistemic_label is not None:
        report.epistemic_label = payload.epistemic_label
    if payload.sections is not None:
        report.sections = [s.model_dump() for s in payload.sections]
    if payload.detection_artifacts is not None:
        report.detection_artifacts = [a.model_dump() for a in payload.detection_artifacts]
    if payload.visuals_config is not None:
        report.visuals_config = payload.visuals_config.model_dump()
    if payload.is_preserved is not None:
        report.is_preserved = payload.is_preserved
    if payload.retention_hold_reason is not None:
        report.retention_hold_reason = payload.retention_hold_reason.strip() or None
    report.updated_at = datetime.now(UTC)

    record_audit_event(
        db,
        organization_id=report.organization_id,
        actor_user_id=actor_user_id,
        action="report.updated",
        target_type="threat_report",
        target_id=str(report.id),
        details={"report_number": report.report_number, "version_number": report.version_number},
    )
    db.commit()
    return report


def add_evidence_link(
    db: Session,
    *,
    report: ThreatReport,
    actor_user_id: UUID,
    payload: ReportEvidenceCreateRequest,
) -> ReportEvidenceLink:
    _ensure_mutable(report)
    cleaned_url = _clean_optional_url(payload.reference_url_snapshot)
    existing = list(
        db.execute(select(ReportEvidenceLink).where(ReportEvidenceLink.report_id == report.id))
        .scalars()
        .all()
    )
    citation_key = (
        payload.citation_key.strip()
        if payload.citation_key and payload.citation_key.strip()
        else f"E-{len(existing) + 1:02d}"
    )
    if any(e.citation_key == citation_key for e in existing):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Citation key '{citation_key}' already exists on this report.",
        )

    fk_map = {
        "ioc": "ioc_id",
        "intel_item": "intelligence_item_id",
        "certin_advisory": "certin_advisory_id",
        "threat_actor": "threat_actor_id",
        "malware": "malware_id",
        "campaign": "campaign_id",
        "vulnerability": "vulnerability_id",
    }
    kwargs: dict[str, object] = {
        "organization_id": report.organization_id,
        "report_id": report.id,
        "created_by_user_id": actor_user_id,
        "citation_key": citation_key,
        "entity_type": payload.entity_type,
        "title_snapshot": (payload.title_snapshot or NOT_ESTABLISHED).strip(),
        "source_name_snapshot": (payload.source_name_snapshot or "Manual Citation").strip(),
        "reference_url_snapshot": cleaned_url,
        "defanged_indicator_snapshot": (
            payload.defanged_indicator_snapshot.strip()
            if payload.defanged_indicator_snapshot
            else None
        ),
        "observed_at_snapshot": payload.observed_at_snapshot,
        "collected_at_snapshot": datetime.now(UTC),
        "epistemic_label": payload.epistemic_label,
        "confidence": payload.confidence,
        "excerpt": payload.excerpt.strip() if payload.excerpt else None,
    }
    target_uuid = _parse_optional_uuid(payload.target_id, "target_id")
    if payload.entity_type in fk_map and target_uuid is not None:
        kwargs[fk_map[payload.entity_type]] = target_uuid

    row = ReportEvidenceLink(**kwargs)
    db.add(row)
    record_audit_event(
        db,
        organization_id=report.organization_id,
        actor_user_id=actor_user_id,
        action="report.evidence_added",
        target_type="threat_report",
        target_id=str(report.id),
        details={"citation_key": citation_key, "entity_type": payload.entity_type},
    )
    db.commit()
    return row


def transition_workflow(
    db: Session,
    *,
    report: ThreatReport,
    actor_user_id: UUID,
    actor_role: str,
    payload: ReportWorkflowRequest,
) -> ThreatReport:
    now = datetime.now(UTC)
    target = payload.target_status
    if target == "reviewed":
        if report.workflow_status != "draft":
            raise HTTPException(
                status_code=409, detail="Only draft reports can move to reviewed status."
            )
        report.workflow_status = "reviewed"
        report.reviewer_user_id = actor_user_id
        report.reviewed_at = now
        if payload.review_notes:
            report.review_notes = payload.review_notes.strip()
        action = "report.reviewed"
        summary = "Moved from draft to reviewed."
    else:
        if report.workflow_status != "reviewed":
            raise HTTPException(status_code=409, detail="Only reviewed reports can be approved.")
        if actor_role != "admin" and not (payload.review_notes and payload.review_notes.strip()):
            raise HTTPException(
                status_code=403,
                detail="Analysts must provide review_notes when approving a reviewed report.",
            )
        report.workflow_status = "approved"
        report.approver_user_id = actor_user_id
        report.approved_at = now
        if payload.review_notes:
            report.review_notes = payload.review_notes.strip()
        action = "report.approved"
        summary = "Report approved and locked immutable."

    report.updated_at = now
    ev_rows = list(
        db.execute(
            select(ReportEvidenceLink)
            .where(ReportEvidenceLink.report_id == report.id)
            .order_by(ReportEvidenceLink.citation_key.asc())
        )
        .scalars()
        .all()
    )
    _record_version_snapshot(
        db, report=report, evidence_rows=ev_rows, actor_user_id=actor_user_id, summary=summary
    )
    record_audit_event(
        db,
        organization_id=report.organization_id,
        actor_user_id=actor_user_id,
        action=action,
        target_type="threat_report",
        target_id=str(report.id),
        details={"report_number": report.report_number, "version_number": report.version_number},
    )
    db.commit()
    return report


def fork_report(
    db: Session,
    *,
    report: ThreatReport,
    actor_user_id: UUID,
    payload: ReportForkRequest,
) -> ThreatReport:
    """Non-destructive fork creating a new draft version (version_number + 1)."""
    max_ver = int(
        db.execute(
            select(func.max(ThreatReport.version_number))
            .where(ThreatReport.organization_id == report.organization_id)
            .where(ThreatReport.report_number == report.report_number)
        ).scalar_one()
        or report.version_number
    )
    ev_rows = list(
        db.execute(select(ReportEvidenceLink).where(ReportEvidenceLink.report_id == report.id))
        .scalars()
        .all()
    )
    # Snapshot parent before forking if not yet snapshotted
    _record_version_snapshot(
        db,
        report=report,
        evidence_rows=ev_rows,
        actor_user_id=actor_user_id,
        summary=payload.change_summary or f"Preserved before fork to v{max_ver + 1}.",
    )
    if payload.mark_parent_superseded and report.workflow_status == "approved":
        report.workflow_status = "superseded"

    now = datetime.now(UTC)
    new_report = ThreatReport(
        organization_id=report.organization_id,
        parent_report_id=report.id,
        report_number=report.report_number,
        template_key=report.template_key,
        title=report.title,
        subtitle=report.subtitle,
        workflow_status="draft",
        version_number=max_ver + 1,
        classification=report.classification,
        handling_note=report.handling_note,
        reporting_period_start=report.reporting_period_start,
        reporting_period_end=report.reporting_period_end,
        confidence=report.confidence,
        epistemic_label=report.epistemic_label,
        source_context_type=report.source_context_type,
        source_context_id=report.source_context_id,
        sections=list(report.sections or []),
        detection_artifacts=list(report.detection_artifacts or []),
        visuals_config=dict(report.visuals_config or {}),
        author_user_id=actor_user_id,
        created_at=now,
        updated_at=now,
    )
    db.add(new_report)
    db.flush()

    for old_ev in ev_rows:
        db.add(
            ReportEvidenceLink(
                organization_id=report.organization_id,
                report_id=new_report.id,
                created_by_user_id=actor_user_id,
                citation_key=old_ev.citation_key,
                entity_type=old_ev.entity_type,
                ioc_id=old_ev.ioc_id,
                intelligence_item_id=old_ev.intelligence_item_id,
                certin_advisory_id=old_ev.certin_advisory_id,
                threat_actor_id=old_ev.threat_actor_id,
                malware_id=old_ev.malware_id,
                campaign_id=old_ev.campaign_id,
                vulnerability_id=old_ev.vulnerability_id,
                title_snapshot=old_ev.title_snapshot,
                source_name_snapshot=old_ev.source_name_snapshot,
                reference_url_snapshot=old_ev.reference_url_snapshot,
                defanged_indicator_snapshot=old_ev.defanged_indicator_snapshot,
                observed_at_snapshot=old_ev.observed_at_snapshot,
                collected_at_snapshot=old_ev.collected_at_snapshot,
                epistemic_label=old_ev.epistemic_label,
                confidence=old_ev.confidence,
                excerpt=old_ev.excerpt,
            )
        )

    record_audit_event(
        db,
        organization_id=report.organization_id,
        actor_user_id=actor_user_id,
        action="report.forked",
        target_type="threat_report",
        target_id=str(new_report.id),
        details={
            "report_number": new_report.report_number,
            "parent_report_id": str(report.id),
            "version_number": new_report.version_number,
        },
    )
    db.commit()
    return new_report


def generate_export(
    db: Session,
    *,
    report: ThreatReport,
    evidence_rows: list[ReportEvidenceLink],
    actor_user_id: UUID,
    actor_role: str,
    export_format: str,
    visual_style: str,
) -> tuple[bytes, str, str, ReportExportJob]:
    if actor_role == "viewer" and report.workflow_status != "approved":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Viewers may only export approved reports.",
        )

    safe_num = _FILENAME_SAFE.sub("-", f"{report.report_number}-v{report.version_number}").strip(
        "-"
    )
    if export_format == "docx":
        filename = f"{safe_num}.docx"
        media_type = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    elif export_format == "pdf":
        filename = f"{safe_num}.pdf"
        media_type = "application/pdf"
    else:
        filename = f"{safe_num}.html"
        media_type = "text/html; charset=utf-8"

    report_dict: dict[str, object] = {
        "report_number": report.report_number,
        "version_number": report.version_number,
        "template_key": report.template_key,
        "title": report.title,
        "subtitle": report.subtitle,
        "workflow_status": report.workflow_status,
        "classification": report.classification,
        "confidence": report.confidence,
        "epistemic_label": report.epistemic_label,
        "reporting_period_start": (
            report.reporting_period_start.isoformat() if report.reporting_period_start else None
        ),
        "reporting_period_end": (
            report.reporting_period_end.isoformat() if report.reporting_period_end else None
        ),
        "sections": list(report.sections or []),
        "detection_artifacts": list(report.detection_artifacts or []),
        "visuals_config": dict(report.visuals_config or {}),
        "evidence_links": [serialize_evidence_row(e) for e in evidence_rows],
    }

    if export_format == "docx":
        content = export_report_docx(report_dict, visual_style=visual_style)
    elif export_format == "pdf":
        content = export_report_pdf(report_dict, visual_style=visual_style)
    else:
        content = export_report_html(report_dict, visual_style=visual_style)

    sha = hashlib.sha256(content).hexdigest()
    job = ReportExportJob(
        organization_id=report.organization_id,
        report_id=report.id,
        version_number=report.version_number,
        export_format=export_format,
        visual_style=visual_style,
        status="completed",
        filename=filename,
        sha256_checksum=sha,
        file_size_bytes=len(content),
        exported_by_user_id=actor_user_id,
    )
    db.add(job)
    record_audit_event(
        db,
        organization_id=report.organization_id,
        actor_user_id=actor_user_id,
        action="report.exported",
        target_type="threat_report",
        target_id=str(report.id),
        details={
            "export_format": export_format,
            "visual_style": visual_style,
            "filename": filename,
            "sha256_checksum": sha,
            "file_size_bytes": len(content),
        },
    )
    db.commit()
    return content, filename, media_type, job
