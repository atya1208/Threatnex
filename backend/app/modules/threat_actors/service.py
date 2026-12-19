from __future__ import annotations

import re
from collections import Counter
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    IOC,
    CertInAdvisory,
    IntelligenceItem,
    ThreatActor,
    ThreatActorEvidence,
)
from app.modules.security.ssrf import SSRFBlockedError, validate_outbound_url
from app.modules.threat_actors.schemas import (
    EvidenceCreateRequest,
    ThreatActorCreateRequest,
    ThreatActorUpdateRequest,
)
from app.modules.users.audit import record_audit_event

_SLUG_RE = re.compile(r"[^a-z0-9]+")
_MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")

NO_EVIDENCE_LIMITATION = (
    "No provenance-backed attribution evidence is attached to this actor profile yet. "
    "Treat attribution fields as unverified analyst notes until evidence is linked."
)


def normalize_slug(raw: str) -> str:
    cleaned = _SLUG_RE.sub("-", raw.strip().lower()).strip("-")
    if not cleaned:
        raise ValueError("Slug must contain at least one alphanumeric character.")
    return cleaned[:160]


def normalize_string_list(values: list[str], *, lower: bool = False) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for val in values:
        item = " ".join(val.strip().split())
        if not item:
            continue
        key = item.lower()
        if key not in seen:
            seen.add(key)
            out.append(key if lower else item)
    return out


def validate_mitre_techniques(values: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in values:
        norm = raw.strip().upper()
        if not norm:
            continue
        if not _MITRE_RE.match(norm):
            raise ValueError(
                f"Invalid MITRE ATT&CK technique ID '{raw}'. Expected format T#### or T####.###."
            )
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def _ensure_slug_unique(
    db: Session,
    *,
    org_id: UUID | None,
    slug: str,
    exclude_id: UUID | None = None,
) -> None:
    stmt = select(ThreatActor).where(ThreatActor.slug == slug)
    if org_id is None:
        stmt = stmt.where(ThreatActor.organization_id.is_(None))
    else:
        stmt = stmt.where(ThreatActor.organization_id == org_id)
    existing = db.execute(stmt).scalar_one_or_none()
    if existing is not None and existing.id != exclude_id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Threat actor slug '{slug}' already exists in this scope.",
        )


def _assert_can_write_scope(role: str, target_org_id: UUID | None, actor_org_id: UUID) -> None:
    if target_org_id is None:
        if role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only admins may create, modify, or delete shared threat actor profiles.",
            )
        return
    if target_org_id != actor_org_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Threat actor not found in your organization.",
        )


def create_threat_actor(
    db: Session,
    *,
    actor_org_id: UUID,
    actor_user_id: UUID,
    actor_role: str,
    payload: ThreatActorCreateRequest,
) -> ThreatActor:
    target_org_id: UUID | None = None if payload.is_shared else actor_org_id
    _assert_can_write_scope(actor_role, target_org_id, actor_org_id)

    name = payload.name.strip()
    if not name:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Threat actor name must not be blank.",
        )
    try:
        slug = normalize_slug(payload.slug or name)
        mitre = validate_mitre_techniques(payload.mitre_techniques)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from None

    _ensure_slug_unique(db, org_id=target_org_id, slug=slug)
    row = ThreatActor(
        organization_id=target_org_id,
        created_by_user_id=actor_user_id,
        name=name,
        slug=slug,
        aliases=normalize_string_list(payload.aliases),
        actor_type=payload.actor_type,
        sophistication=payload.sophistication,
        primary_motivation=payload.primary_motivation,
        suspected_origin=payload.suspected_origin.strip() if payload.suspected_origin else None,
        target_sectors=normalize_string_list(payload.target_sectors),
        target_regions=normalize_string_list(payload.target_regions),
        mitre_techniques=mitre,
        description=payload.description.strip() if payload.description else None,
        activity_status=payload.activity_status,
        first_seen_at=payload.first_seen_at,
        last_seen_at=payload.last_seen_at,
        attribution_confidence=payload.attribution_confidence,
        epistemic_label=payload.epistemic_label,
        classification=payload.classification,
    )
    db.add(row)
    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="threat_actor.created",
        target_type="threat_actor",
        target_id=str(row.id),
        details={
            "slug": slug,
            "is_shared": payload.is_shared,
            "actor_type": payload.actor_type,
            "attribution_confidence": payload.attribution_confidence,
        },
    )
    db.commit()
    return row


def update_threat_actor(
    db: Session,
    *,
    row: ThreatActor,
    actor_org_id: UUID,
    actor_user_id: UUID,
    actor_role: str,
    payload: ThreatActorUpdateRequest,
) -> ThreatActor:
    _assert_can_write_scope(actor_role, row.organization_id, actor_org_id)
    if payload.name is not None:
        cleaned_name = payload.name.strip()
        if not cleaned_name:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Threat actor name must not be blank.",
            )
        row.name = cleaned_name
    if payload.aliases is not None:
        row.aliases = normalize_string_list(payload.aliases)
    if payload.actor_type is not None:
        row.actor_type = payload.actor_type
    if payload.sophistication is not None:
        row.sophistication = payload.sophistication
    if payload.primary_motivation is not None:
        row.primary_motivation = payload.primary_motivation
    if payload.suspected_origin is not None:
        row.suspected_origin = payload.suspected_origin.strip() or None
    if payload.target_sectors is not None:
        row.target_sectors = normalize_string_list(payload.target_sectors)
    if payload.target_regions is not None:
        row.target_regions = normalize_string_list(payload.target_regions)
    if payload.mitre_techniques is not None:
        try:
            row.mitre_techniques = validate_mitre_techniques(payload.mitre_techniques)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from None
    if payload.description is not None:
        row.description = payload.description.strip() or None
    if payload.activity_status is not None:
        row.activity_status = payload.activity_status
    if payload.first_seen_at is not None:
        row.first_seen_at = payload.first_seen_at
    if payload.last_seen_at is not None:
        row.last_seen_at = payload.last_seen_at
    if payload.attribution_confidence is not None:
        row.attribution_confidence = payload.attribution_confidence
    if payload.epistemic_label is not None:
        row.epistemic_label = payload.epistemic_label
    if payload.classification is not None:
        row.classification = payload.classification

    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="threat_actor.updated",
        target_type="threat_actor",
        target_id=str(row.id),
        details={"slug": row.slug, "activity_status": row.activity_status},
    )
    db.commit()
    return row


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


def add_actor_evidence(
    db: Session,
    *,
    actor: ThreatActor,
    actor_org_id: UUID,
    actor_user_id: UUID,
    actor_role: str,
    payload: EvidenceCreateRequest,
) -> ThreatActorEvidence:
    source_name = payload.source_name.strip()
    summary = payload.summary.strip()
    if not source_name or not summary:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="source_name and summary must not be blank.",
        )

    cleaned_url: str | None = None
    if payload.source_reference_url and payload.source_reference_url.strip():
        try:
            validated = validate_outbound_url(
                payload.source_reference_url.strip(),
                resolve_dns=False,
            )
            cleaned_url = validated.url
        except SSRFBlockedError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Invalid source_reference_url: {exc}",
            ) from None

    ioc_id = _parse_optional_uuid(payload.ioc_id, "ioc_id")
    intel_id = _parse_optional_uuid(payload.intelligence_item_id, "intelligence_item_id")
    certin_id = _parse_optional_uuid(payload.certin_advisory_id, "certin_advisory_id")

    force_org_private = actor.organization_id is not None

    if payload.evidence_type == "ioc_link":
        if ioc_id is None or intel_id is not None or certin_id is not None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="ioc_link evidence requires ioc_id only.",
            )
        ioc = db.execute(
            select(IOC).where(IOC.id == ioc_id).where(IOC.organization_id == actor_org_id)
        ).scalar_one_or_none()
        if ioc is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Linked IOC not found in your organization.",
            )
        # Strict no-leak rule: org-private IOC evidence can NEVER be shared (NULL).
        force_org_private = True

    elif payload.evidence_type == "intel_item":
        if intel_id is None or ioc_id is not None or certin_id is not None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="intel_item evidence requires intelligence_item_id only.",
            )
        item = db.execute(
            select(IntelligenceItem)
            .where(IntelligenceItem.id == intel_id)
            .where(
                or_(
                    IntelligenceItem.organization_id.is_(None),
                    IntelligenceItem.organization_id == actor_org_id,
                )
            )
        ).scalar_one_or_none()
        if item is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Linked intelligence item not found.",
            )
        if item.organization_id is not None:
            force_org_private = True

    elif payload.evidence_type == "certin_advisory":
        if certin_id is None or ioc_id is not None or intel_id is not None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="certin_advisory evidence requires certin_advisory_id only.",
            )
        adv = db.execute(
            select(CertInAdvisory)
            .where(CertInAdvisory.id == certin_id)
            .where(
                or_(
                    CertInAdvisory.organization_id.is_(None),
                    CertInAdvisory.organization_id == actor_org_id,
                )
            )
        ).scalar_one_or_none()
        if adv is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Linked CERT-In advisory not found.",
            )
        if adv.organization_id is not None:
            force_org_private = True

    else:
        if ioc_id is not None or intel_id is not None or certin_id is not None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"{payload.evidence_type} evidence must not include target FK IDs.",
            )

    if payload.is_shared and not force_org_private:
        if actor_role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only admins may attach shared attribution evidence.",
            )
        ev_org_id: UUID | None = None
    else:
        ev_org_id = actor_org_id

    ev = ThreatActorEvidence(
        organization_id=ev_org_id,
        actor_id=actor.id,
        created_by_user_id=actor_user_id,
        evidence_type=payload.evidence_type,
        ioc_id=ioc_id,
        intelligence_item_id=intel_id,
        certin_advisory_id=certin_id,
        source_name=source_name,
        source_reference_url=cleaned_url,
        summary=summary,
        confidence=payload.confidence,
        epistemic_label=payload.epistemic_label,
        observed_at=payload.observed_at,
    )
    db.add(ev)
    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="threat_actor.evidence_added",
        target_type="threat_actor",
        target_id=str(actor.id),
        details={
            "evidence_type": payload.evidence_type,
            "scoped_org_private": ev_org_id is not None,
            "confidence": payload.confidence,
        },
    )
    db.commit()
    return ev


def compute_actor_facets(
    actors: list[ThreatActor],
    total_evidence_links: int,
) -> dict[str, object]:
    by_type = Counter(a.actor_type for a in actors)
    by_motivation = Counter(a.primary_motivation for a in actors)
    by_status = Counter(a.activity_status for a in actors)
    return {
        "by_actor_type": dict(sorted(by_type.items())),
        "by_motivation": dict(sorted(by_motivation.items())),
        "by_status": dict(sorted(by_status.items())),
        "total_evidence_links": total_evidence_links,
    }
