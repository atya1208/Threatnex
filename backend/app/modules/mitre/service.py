from __future__ import annotations

from collections import Counter
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    IOC,
    Campaign,
    CertInAdvisory,
    HuntCase,
    IntelligenceItem,
    MalwareFamily,
    MitreMapping,
    MitreTactic,
    MitreTechnique,
    ThreatActor,
    Vulnerability,
)
from app.modules.mitre.catalog_seed import (
    ATTACK_VERSION,
    CATALOG_SCOPE_STARTER,
    CURATED_STARTER_TECHNIQUES,
    ENTERPRISE_TACTICS_V20_1,
)
from app.modules.mitre.schemas import CreateMitreMappingRequest
from app.modules.security.ssrf import SSRFBlockedError, validate_outbound_url
from app.modules.users.audit import record_audit_event

_ENTITY_FK_MAP: dict[str, tuple[str, object, bool]] = {
    # entity_type -> (fk_column_name, model_cls, supports_shared)
    "threat_actor": ("threat_actor_id", ThreatActor, True),
    "malware": ("malware_id", MalwareFamily, True),
    "campaign": ("campaign_id", Campaign, True),
    "vulnerability": ("vulnerability_id", Vulnerability, True),
    "ioc": ("ioc_id", IOC, False),
    "intel_item": ("intelligence_item_id", IntelligenceItem, True),
    "certin_advisory": ("certin_advisory_id", CertInAdvisory, True),
    "hunt_case": ("hunt_case_id", HuntCase, False),
}


def seed_starter_catalog(db: Session) -> tuple[int, int, int, int]:
    """Idempotently seed the 15 v20.1 Enterprise tactics + curated starter techniques."""
    existing_tactics = {
        t.tactic_id
        for t in db.execute(
            select(MitreTactic)
            .where(MitreTactic.domain == "enterprise")
            .where(MitreTactic.organization_id.is_(None))
        )
        .scalars()
        .all()
    }
    tactics_created = 0
    tactics_existing = 0
    for spec in ENTERPRISE_TACTICS_V20_1:
        tid = str(spec["tactic_id"])
        if tid in existing_tactics:
            tactics_existing += 1
            continue
        db.add(
            MitreTactic(
                organization_id=None,
                tactic_id=tid,
                domain="enterprise",
                name=str(spec["name"]),
                short_name=str(spec["short_name"]),
                description=str(spec["description"]),
                display_order=int(spec["display_order"]),  # type: ignore[arg-type]
                attack_version=ATTACK_VERSION,
            )
        )
        tactics_created += 1

    existing_techs = {
        t.technique_id
        for t in db.execute(
            select(MitreTechnique)
            .where(MitreTechnique.domain == "enterprise")
            .where(MitreTechnique.organization_id.is_(None))
        )
        .scalars()
        .all()
    }
    tech_created = 0
    tech_existing = 0
    for spec in CURATED_STARTER_TECHNIQUES:
        tech_id = str(spec["technique_id"])
        if tech_id in existing_techs:
            tech_existing += 1
            continue
        db.add(
            MitreTechnique(
                organization_id=None,
                technique_id=tech_id,
                parent_technique_id=(
                    str(spec["parent_technique_id"]) if spec["parent_technique_id"] else None
                ),
                is_subtechnique=bool(spec["is_subtechnique"]),
                domain="enterprise",
                name=str(spec["name"]),
                tactic_ids=list(spec["tactic_ids"]),  # type: ignore[arg-type]
                platforms=list(spec["platforms"]),  # type: ignore[arg-type]
                description=str(spec["description"]),
                detection_guidance=str(spec["detection_guidance"]),
                is_deprecated=False,
                is_revoked=False,
                attack_version=ATTACK_VERSION,
                catalog_source=CATALOG_SCOPE_STARTER,
                reference_url=str(spec["reference_url"]),
            )
        )
        tech_created += 1

    if tactics_created or tech_created:
        db.flush()
    return tactics_created, tactics_existing, tech_created, tech_existing


def collect_entity_array_counts(db: Session, org_id: UUID) -> Counter[str]:
    """Count visible M24/M25/M26/M16 entity records referencing each ATT&CK technique ID."""
    counts: Counter[str] = Counter()
    for model in (ThreatActor, MalwareFamily, Campaign, IntelligenceItem):
        rows = list(
            db.execute(
                select(model).where(
                    or_(model.organization_id.is_(None), model.organization_id == org_id)
                )
            )
            .scalars()
            .all()
        )
        for row in rows:
            techs = getattr(row, "mitre_techniques", None) or []
            seen: set[str] = set()
            for raw in techs:
                tid = str(raw).strip().upper()
                if tid and tid not in seen:
                    seen.add(tid)
                    counts[tid] += 1
    return counts


def _clean_optional_url(raw: str | None) -> str | None:
    if not raw or not raw.strip():
        return None
    try:
        return validate_outbound_url(raw.strip(), resolve_dns=False).url
    except SSRFBlockedError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid source_reference_url: {exc}",
        ) from None


def create_mitre_mapping(
    db: Session,
    *,
    payload: CreateMitreMappingRequest,
    actor_org_id: UUID,
    actor_user_id: UUID,
    actor_role: str,
) -> MitreMapping:
    cleaned_url = _clean_optional_url(payload.source_reference_url)
    fk_col, model_cls, supports_shared = _ENTITY_FK_MAP[payload.entity_type]
    target_org_is_private = not supports_shared
    fk_kwargs: dict[str, UUID] = {}

    if payload.target_id and payload.target_id.strip():
        try:
            target_uuid = UUID(payload.target_id.strip())
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid UUID for target_id.") from None
        if supports_shared:
            target_row = db.execute(
                select(model_cls)  # type: ignore[arg-type]
                .where(model_cls.id == target_uuid)  # type: ignore[attr-defined]
                .where(
                    or_(
                        model_cls.organization_id.is_(None),  # type: ignore[attr-defined]
                        model_cls.organization_id == actor_org_id,  # type: ignore[attr-defined]
                    )
                )
            ).scalar_one_or_none()
        else:
            target_row = db.execute(
                select(model_cls)  # type: ignore[arg-type]
                .where(model_cls.id == target_uuid)  # type: ignore[attr-defined]
                .where(model_cls.organization_id == actor_org_id)  # type: ignore[attr-defined]
            ).scalar_one_or_none()
        if target_row is None:
            raise HTTPException(status_code=404, detail=f"{payload.entity_type} target not found.")
        if getattr(target_row, "organization_id", None) is not None:
            target_org_is_private = True
        fk_kwargs[fk_col] = target_uuid

    # Strict no-leak hybrid scoping: org-private targets ALWAYS stay org-private
    if target_org_is_private or actor_role != "admin" or not payload.is_shared:
        owner_org_id: UUID | None = actor_org_id
    else:
        owner_org_id = None

    # M44 application-level duplicate guard (without altering migration 0028)
    fk_attr = getattr(MitreMapping, fk_col)
    dup_q = (
        select(MitreMapping)
        .where(
            MitreMapping.organization_id.is_(None)
            if owner_org_id is None
            else MitreMapping.organization_id == owner_org_id
        )
        .where(MitreMapping.technique_id == payload.technique_id)
        .where(MitreMapping.entity_type == payload.entity_type)
    )
    if fk_col in fk_kwargs:
        dup_q = dup_q.where(fk_attr == fk_kwargs[fk_col])
    else:
        dup_q = dup_q.where(fk_attr.is_(None))
    if db.execute(dup_q).scalar_one_or_none() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Duplicate MITRE ATT&CK mapping already exists for this target.",
        )

    mapping = MitreMapping(
        organization_id=owner_org_id,
        created_by_user_id=actor_user_id,
        technique_id=payload.technique_id,
        tactic_id=payload.tactic_id,
        entity_type=payload.entity_type,
        source_name=payload.source_name.strip(),
        source_reference_url=cleaned_url,
        evidence_summary=payload.evidence_summary.strip(),
        confidence=payload.confidence,
        epistemic_label=payload.epistemic_label,
        observed_at=payload.observed_at,
        **fk_kwargs,
    )
    db.add(mapping)
    db.flush()
    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="mitre.mapping_added",
        target_type="mitre_mapping",
        target_id=str(mapping.id),
        details={
            "technique_id": mapping.technique_id,
            "entity_type": mapping.entity_type,
            "is_shared": owner_org_id is None,
        },
    )
    db.commit()
    return mapping
