from __future__ import annotations

import re
from collections import Counter
from datetime import UTC, datetime
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    IOC,
    Campaign,
    CampaignLink,
    CertInAdvisory,
    IntelligenceItem,
    MalwareFamily,
    ThreatActor,
)
from app.modules.campaigns.schemas import (
    CampaignCreateRequest,
    CampaignLinkCreateRequest,
    CampaignUpdateRequest,
)
from app.modules.security.ssrf import SSRFBlockedError, validate_outbound_url
from app.modules.threat_actors.service import (
    normalize_slug,
    normalize_string_list,
    validate_mitre_techniques,
)
from app.modules.users.audit import record_audit_event

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")

NO_CAMPAIGN_EVIDENCE_LIMITATION = (
    "No timeline events or provenance-backed entity links are attached to this campaign yet. "
    "Treat campaign details as unverified analyst notes until evidence is linked."
)


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def validate_cve_ids(values: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in values:
        norm = raw.strip().upper()
        if not norm:
            continue
        if not _CVE_RE.match(norm):
            raise ValueError(f"Invalid CVE ID '{raw}'. Expected format CVE-YYYY-NNNN+.")
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def _validate_observed_window(
    first_dt: datetime | None,
    last_dt: datetime | None,
) -> None:
    f_utc = _as_utc(first_dt)
    l_utc = _as_utc(last_dt)
    if f_utc is not None and l_utc is not None and l_utc < f_utc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="last_observed_at must not be earlier than first_observed_at.",
        )


def _assert_can_write_scope(role: str, target_org_id: UUID | None, actor_org_id: UUID) -> None:
    if target_org_id is None:
        if role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only admins may create, modify, or delete shared campaign profiles.",
            )
        return
    if target_org_id != actor_org_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Campaign not found in your organization.",
        )


def _ensure_slug_unique(
    db: Session,
    *,
    org_id: UUID | None,
    slug: str,
    exclude_id: UUID | None = None,
) -> None:
    stmt = select(Campaign).where(Campaign.slug == slug)
    if org_id is None:
        stmt = stmt.where(Campaign.organization_id.is_(None))
    else:
        stmt = stmt.where(Campaign.organization_id == org_id)
    existing = db.execute(stmt).scalar_one_or_none()
    if existing is not None and existing.id != exclude_id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Campaign slug '{slug}' already exists in this scope.",
        )


def create_campaign(
    db: Session,
    *,
    actor_org_id: UUID,
    actor_user_id: UUID,
    actor_role: str,
    payload: CampaignCreateRequest,
) -> Campaign:
    target_org_id: UUID | None = None if payload.is_shared else actor_org_id
    _assert_can_write_scope(actor_role, target_org_id, actor_org_id)

    name = payload.name.strip()
    if not name:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Campaign name must not be blank.",
        )
    _validate_observed_window(payload.first_observed_at, payload.last_observed_at)
    try:
        slug = normalize_slug(payload.slug or name)
        cves = validate_cve_ids(payload.cve_ids)
        mitre = validate_mitre_techniques(payload.mitre_techniques)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from None

    _ensure_slug_unique(db, org_id=target_org_id, slug=slug)
    row = Campaign(
        organization_id=target_org_id,
        created_by_user_id=actor_user_id,
        name=name,
        slug=slug,
        aliases=normalize_string_list(payload.aliases),
        campaign_type=payload.campaign_type,
        status=payload.status,
        objective=payload.objective.strip() if payload.objective else None,
        description=payload.description.strip() if payload.description else None,
        target_sectors=normalize_string_list(payload.target_sectors),
        target_regions=normalize_string_list(payload.target_regions),
        cve_ids=cves,
        mitre_techniques=mitre,
        first_observed_at=payload.first_observed_at,
        last_observed_at=payload.last_observed_at,
        confidence=payload.confidence,
        epistemic_label=payload.epistemic_label,
        classification=payload.classification,
    )
    db.add(row)
    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="campaign.created",
        target_type="campaign",
        target_id=str(row.id),
        details={
            "slug": slug,
            "is_shared": payload.is_shared,
            "campaign_type": payload.campaign_type,
            "status": payload.status,
        },
    )
    db.commit()
    return row


def update_campaign(
    db: Session,
    *,
    row: Campaign,
    actor_org_id: UUID,
    actor_user_id: UUID,
    actor_role: str,
    payload: CampaignUpdateRequest,
) -> Campaign:
    _assert_can_write_scope(actor_role, row.organization_id, actor_org_id)
    new_first = (
        payload.first_observed_at
        if payload.first_observed_at is not None
        else row.first_observed_at
    )
    new_last = (
        payload.last_observed_at if payload.last_observed_at is not None else row.last_observed_at
    )
    _validate_observed_window(new_first, new_last)

    if payload.name is not None:
        cleaned = payload.name.strip()
        if not cleaned:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Campaign name must not be blank.",
            )
        row.name = cleaned
    if payload.aliases is not None:
        row.aliases = normalize_string_list(payload.aliases)
    if payload.campaign_type is not None:
        row.campaign_type = payload.campaign_type
    if payload.status is not None:
        row.status = payload.status
    if payload.objective is not None:
        row.objective = payload.objective.strip() or None
    if payload.description is not None:
        row.description = payload.description.strip() or None
    if payload.target_sectors is not None:
        row.target_sectors = normalize_string_list(payload.target_sectors)
    if payload.target_regions is not None:
        row.target_regions = normalize_string_list(payload.target_regions)
    if payload.cve_ids is not None:
        try:
            row.cve_ids = validate_cve_ids(payload.cve_ids)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from None
    if payload.mitre_techniques is not None:
        try:
            row.mitre_techniques = validate_mitre_techniques(payload.mitre_techniques)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from None
    if payload.first_observed_at is not None:
        row.first_observed_at = payload.first_observed_at
    if payload.last_observed_at is not None:
        row.last_observed_at = payload.last_observed_at
    if payload.confidence is not None:
        row.confidence = payload.confidence
    if payload.epistemic_label is not None:
        row.epistemic_label = payload.epistemic_label
    if payload.classification is not None:
        row.classification = payload.classification

    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="campaign.updated",
        target_type="campaign",
        target_id=str(row.id),
        details={"slug": row.slug, "status": row.status},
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


def add_campaign_link(
    db: Session,
    *,
    campaign: Campaign,
    actor_org_id: UUID,
    actor_user_id: UUID,
    actor_role: str,
    payload: CampaignLinkCreateRequest,
) -> CampaignLink:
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

    actor_id = _parse_optional_uuid(payload.threat_actor_id, "threat_actor_id")
    malware_id = _parse_optional_uuid(payload.malware_id, "malware_id")
    ioc_id = _parse_optional_uuid(payload.ioc_id, "ioc_id")
    intel_id = _parse_optional_uuid(payload.intelligence_item_id, "intelligence_item_id")
    certin_id = _parse_optional_uuid(payload.certin_advisory_id, "certin_advisory_id")

    force_org_private = campaign.organization_id is not None

    if payload.link_type == "threat_actor_link":
        if actor_id is None or any(
            x is not None for x in (malware_id, ioc_id, intel_id, certin_id)
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="threat_actor_link requires threat_actor_id only.",
            )
        actor = db.execute(
            select(ThreatActor)
            .where(ThreatActor.id == actor_id)
            .where(
                or_(
                    ThreatActor.organization_id.is_(None),
                    ThreatActor.organization_id == actor_org_id,
                )
            )
        ).scalar_one_or_none()
        if actor is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Linked threat actor not found.",
            )
        if actor.organization_id is not None:
            force_org_private = True

    elif payload.link_type == "malware_link":
        if malware_id is None or any(
            x is not None for x in (actor_id, ioc_id, intel_id, certin_id)
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="malware_link requires malware_id only.",
            )
        mw = db.execute(
            select(MalwareFamily)
            .where(MalwareFamily.id == malware_id)
            .where(
                or_(
                    MalwareFamily.organization_id.is_(None),
                    MalwareFamily.organization_id == actor_org_id,
                )
            )
        ).scalar_one_or_none()
        if mw is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Linked malware family not found.",
            )
        if mw.organization_id is not None:
            force_org_private = True

    elif payload.link_type == "ioc_link":
        if ioc_id is None or any(
            x is not None for x in (actor_id, malware_id, intel_id, certin_id)
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="ioc_link requires ioc_id only.",
            )
        ioc = db.execute(
            select(IOC).where(IOC.id == ioc_id).where(IOC.organization_id == actor_org_id)
        ).scalar_one_or_none()
        if ioc is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Linked IOC not found in your organization.",
            )
        force_org_private = True

    elif payload.link_type == "intel_item":
        if intel_id is None or any(
            x is not None for x in (actor_id, malware_id, ioc_id, certin_id)
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="intel_item requires intelligence_item_id only.",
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

    elif payload.link_type == "certin_advisory":
        if certin_id is None or any(
            x is not None for x in (actor_id, malware_id, ioc_id, intel_id)
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="certin_advisory requires certin_advisory_id only.",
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
        if any(x is not None for x in (actor_id, malware_id, ioc_id, intel_id, certin_id)):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"{payload.link_type} must not include target FK IDs.",
            )

    if payload.is_shared and not force_org_private:
        if actor_role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only admins may attach shared campaign links.",
            )
        link_org_id: UUID | None = None
    else:
        link_org_id = actor_org_id

    link = CampaignLink(
        organization_id=link_org_id,
        campaign_id=campaign.id,
        created_by_user_id=actor_user_id,
        link_type=payload.link_type,
        kill_chain_phase=payload.kill_chain_phase,
        threat_actor_id=actor_id,
        malware_id=malware_id,
        ioc_id=ioc_id,
        intelligence_item_id=intel_id,
        certin_advisory_id=certin_id,
        source_name=source_name,
        source_reference_url=cleaned_url,
        summary=summary,
        confidence=payload.confidence,
        epistemic_label=payload.epistemic_label,
        event_at=payload.event_at,
    )
    db.add(link)
    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="campaign.link_added",
        target_type="campaign",
        target_id=str(campaign.id),
        details={
            "link_type": payload.link_type,
            "kill_chain_phase": payload.kill_chain_phase,
            "scoped_org_private": link_org_id is not None,
        },
    )
    db.commit()
    return link


def sort_campaign_timeline(links: list[CampaignLink]) -> list[CampaignLink]:
    """Chronological timeline order: dated event_at ascending first, null event_at last."""
    max_dt = datetime.max.replace(tzinfo=UTC)
    return sorted(
        links,
        key=lambda lnk: (
            1 if lnk.event_at is None else 0,
            _as_utc(lnk.event_at) or max_dt,
            _as_utc(lnk.created_at) or max_dt,
        ),
    )


def compute_campaign_facets(campaigns: list[Campaign], total_links: int) -> dict[str, object]:
    by_type = Counter(c.campaign_type for c in campaigns)
    by_status = Counter(c.status for c in campaigns)
    reg_counter: Counter[str] = Counter()
    for c in campaigns:
        for r in c.target_regions or []:
            reg_counter[r] += 1
    return {
        "by_campaign_type": dict(sorted(by_type.items())),
        "by_status": dict(sorted(by_status.items())),
        "by_region": dict(sorted(reg_counter.items())),
        "total_links": total_links,
    }
