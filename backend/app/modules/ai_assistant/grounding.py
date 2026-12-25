from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    IOC,
    Campaign,
    CertInAdvisory,
    HuntCase,
    IntelligenceItem,
    MalwareFamily,
    MitreTechnique,
    ThreatActor,
    ThreatReport,
    Vulnerability,
)


def load_mitre_labels(db: Session, org_id: UUID) -> dict[str, str]:
    rows = list(
        db.execute(
            select(MitreTechnique).where(
                or_(
                    MitreTechnique.organization_id.is_(None),
                    MitreTechnique.organization_id == org_id,
                )
            )
        )
        .scalars()
        .all()
    )
    return {r.technique_id.upper(): r.name for r in rows}


def load_grounded_context(
    db: Session,
    *,
    org_id: UUID,
    source_entity_type: str,
    source_entity_id: str | None,
) -> tuple[str, list[dict[str, object]], str | None, UUID | None]:
    """Load visible DB context text, citations, derived TLP, and parsed UUID."""
    if source_entity_type == "none" or not source_entity_id or not source_entity_id.strip():
        return "", [], None, None

    try:
        uid = UUID(source_entity_id.strip())
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid UUID for source_entity_id.") from None

    model_map: dict[str, tuple[Any, bool]] = {
        "intel_item": (IntelligenceItem, True),
        "certin_advisory": (CertInAdvisory, True),
        "ioc": (IOC, False),
        "threat_actor": (ThreatActor, True),
        "malware": (MalwareFamily, True),
        "campaign": (Campaign, True),
        "vulnerability": (Vulnerability, True),
        "hunt_case": (HuntCase, False),
        "report": (ThreatReport, False),
    }
    model_cls, hybrid = model_map[source_entity_type]
    q = select(model_cls).where(model_cls.id == uid)
    if hybrid:
        q = q.where(
            or_(
                model_cls.organization_id.is_(None),
                model_cls.organization_id == org_id,
            )
        )
    else:
        q = q.where(model_cls.organization_id == org_id)
    row = db.execute(q).scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=404, detail=f"{source_entity_type} grounding record not found."
        )

    derived_tlp: str | None = getattr(row, "classification", None)
    if source_entity_type == "intel_item":
        text = f"Title: {row.title}\nSummary: {row.summary or ''}"
        cite = {
            "label": row.title[:140],
            "source_name": row.source_name_snapshot,
            "record_id": str(row.id),
            "reference_url": row.canonical_url,
            "observed_at": row.published_at.isoformat() if row.published_at else None,
        }
    elif source_entity_type == "certin_advisory":
        text = f"{row.advisory_id}: {row.title}\nSeverity: {row.severity}\n{row.summary or ''}"
        cite = {
            "label": f"{row.advisory_id} — {row.title[:120]}",
            "source_name": "CERT-In",
            "record_id": str(row.id),
            "reference_url": row.original_url,
            "observed_at": row.published_at.isoformat() if row.published_at else None,
        }
    elif source_entity_type == "ioc":
        text = (
            f"IOC ({row.ioc_type}): {row.defanged_value}\n"
            f"Severity: {row.severity} | Confidence: {row.confidence}%\n"
            f"Description: {row.description or ''}"
        )
        cite = {
            "label": row.defanged_value,
            "source_name": row.source_name,
            "record_id": str(row.id),
            "reference_url": row.source_reference_url,
            "observed_at": row.first_seen_at.isoformat() if row.first_seen_at else None,
        }
    elif source_entity_type == "threat_actor":
        text = (
            f"Threat Actor: {row.name} ({row.actor_type})\n"
            f"ATT&CK: {', '.join(row.mitre_techniques or [])}\n"
            f"{row.description or ''}"
        )
        cite = {
            "label": row.name,
            "source_name": "Threat Actor Registry",
            "record_id": str(row.id),
            "reference_url": None,
            "observed_at": row.last_seen_at.isoformat() if row.last_seen_at else None,
        }
    elif source_entity_type == "malware":
        text = (
            f"Malware Family: {row.name} ({row.malware_type})\n"
            f"Capabilities: {', '.join(row.capabilities or [])}\n"
            f"ATT&CK: {', '.join(row.mitre_techniques or [])}\n"
            f"{row.description or ''}"
        )
        cite = {
            "label": row.name,
            "source_name": "Malware Registry",
            "record_id": str(row.id),
            "reference_url": None,
            "observed_at": row.last_seen_at.isoformat() if row.last_seen_at else None,
        }
    elif source_entity_type == "campaign":
        text = (
            f"Campaign: {row.name} ({row.status})\n"
            f"CVEs: {', '.join(row.cve_ids or [])}\n"
            f"ATT&CK: {', '.join(row.mitre_techniques or [])}\n"
            f"{row.description or ''}"
        )
        cite = {
            "label": row.name,
            "source_name": "Campaign Registry",
            "record_id": str(row.id),
            "reference_url": None,
            "observed_at": row.last_observed_at.isoformat() if row.last_observed_at else None,
        }
    elif source_entity_type == "vulnerability":
        text = (
            f"Vulnerability: {row.cve_id} — {row.title}\n"
            f"Severity: {row.severity} | CVSS: {row.cvss_score}\n"
            f"{row.description or ''}"
        )
        cite = {
            "label": row.cve_id,
            "source_name": row.source_name,
            "record_id": str(row.id),
            "reference_url": row.source_reference_url,
            "observed_at": row.published_at.isoformat() if row.published_at else None,
        }
    elif source_entity_type == "hunt_case":
        text = (
            f"Hunt Case {row.case_code}: {row.title}\n"
            f"Hypothesis: {row.hypothesis or ''}\n"
            f"{row.summary or ''}"
        )
        cite = {
            "label": f"{row.case_code} — {row.title[:100]}",
            "source_name": "Threat Hunting Room",
            "record_id": str(row.id),
            "reference_url": None,
            "observed_at": row.created_at.isoformat() if row.created_at else None,
        }
    else:  # report
        text = f"Report {row.report_number}: {row.title}\nStatus: {row.workflow_status}"
        cite = {
            "label": f"{row.report_number} — {row.title[:100]}",
            "source_name": "Report Studio",
            "record_id": str(row.id),
            "reference_url": None,
            "observed_at": row.created_at.isoformat() if row.created_at else None,
        }

    return text, [cite], derived_tlp, uid


def build_evidence_bundle(
    db: Session,
    *,
    org_id: UUID,
    user: Any | None,
    source_entity_type: str,
    source_entity_id: str | None,
) -> tuple[str, list[dict[str, object]], str | None, UUID | None]:
    """Build org-scoped, Section 17 visibility-enforced evidence bundle for AI grounding."""
    text, citations, derived_tlp, uid = load_grounded_context(
        db,
        org_id=org_id,
        source_entity_type=source_entity_type,
        source_entity_id=source_entity_id,
    )
    if uid is not None and user is not None and source_entity_type in ("hunt_case", "report"):
        from app.modules.users.granular_rbac import can_access_record

        entity_kind = "hunt_case" if source_entity_type == "hunt_case" else "threat_report"
        model_cls = HuntCase if source_entity_type == "hunt_case" else ThreatReport
        row = db.execute(
            select(model_cls)
            .where(model_cls.id == uid)
            .where(model_cls.organization_id == org_id)
        ).scalar_one_or_none()
        if row is None:
            raise HTTPException(
                status_code=404, detail=f"{source_entity_type} grounding record not found."
            )
        owner_id = getattr(row, "owner_user_id", None) or getattr(row, "created_by_user_id", None)
        visibility = getattr(row, "visibility", "org_wide") or "org_wide"
        if not can_access_record(
            db,
            user,
            organization_id=org_id,
            entity_type=entity_kind,
            entity_id=uid,
            owner_user_id=owner_id,
            visibility=visibility,
        ):
            raise HTTPException(
                status_code=404, detail=f"{source_entity_type} grounding record not found."
            )
    return text, citations, derived_tlp, uid
