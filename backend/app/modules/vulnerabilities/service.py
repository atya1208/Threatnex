from __future__ import annotations

import re
from collections import Counter
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    IOC,
    Campaign,
    CertInAdvisory,
    IntelligenceItem,
    MalwareFamily,
    ThreatActor,
    Vulnerability,
    VulnerabilityLink,
)
from app.modules.security.ssrf import SSRFBlockedError, validate_outbound_url
from app.modules.threat_actors.service import normalize_string_list
from app.modules.users.audit import record_audit_event
from app.modules.vulnerabilities.schemas import (
    VulnerabilityCreateRequest,
    VulnerabilityLinkCreateRequest,
    VulnerabilityUpdateRequest,
)

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_CWE_RE = re.compile(r"^CWE-\d+$")


def normalize_cve_id(raw: str) -> str:
    norm = raw.strip().upper()
    if not _CVE_RE.match(norm):
        raise ValueError(f"Invalid CVE ID '{raw}'. Expected format CVE-YYYY-NNNN+.")
    return norm


def validate_cwe_ids(values: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in values:
        norm = raw.strip().upper()
        if not norm:
            continue
        if not _CWE_RE.match(norm):
            raise ValueError(f"Invalid CWE ID '{raw}'. Expected format CWE-###.")
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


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


def _assert_can_write_scope(role: str, target_org_id: UUID | None, actor_org_id: UUID) -> None:
    if target_org_id is None:
        if role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only admins may create, modify, or delete shared vulnerabilities.",
            )
        return
    if target_org_id != actor_org_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability not found in your organization.",
        )


def _ensure_cve_unique(
    db: Session,
    *,
    org_id: UUID | None,
    cve_id: str,
) -> None:
    stmt = select(Vulnerability).where(Vulnerability.cve_id == cve_id)
    if org_id is None:
        stmt = stmt.where(Vulnerability.organization_id.is_(None))
    else:
        stmt = stmt.where(Vulnerability.organization_id == org_id)
    existing = db.execute(stmt).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Vulnerability '{cve_id}' already exists in this scope.",
        )


def create_vulnerability(
    db: Session,
    *,
    actor_org_id: UUID,
    actor_user_id: UUID,
    actor_role: str,
    payload: VulnerabilityCreateRequest,
) -> Vulnerability:
    target_org_id: UUID | None = None if payload.is_shared else actor_org_id
    _assert_can_write_scope(actor_role, target_org_id, actor_org_id)

    title = payload.title.strip()
    source_name = payload.source_name.strip()
    if not title or not source_name:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="title and source_name must not be blank.",
        )
    try:
        cve_id = normalize_cve_id(payload.cve_id)
        cwes = validate_cwe_ids(payload.cwe_ids)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from None

    cleaned_url = _clean_optional_url(payload.source_reference_url)
    _ensure_cve_unique(db, org_id=target_org_id, cve_id=cve_id)

    row = Vulnerability(
        organization_id=target_org_id,
        created_by_user_id=actor_user_id,
        cve_id=cve_id,
        title=title,
        description=payload.description.strip() if payload.description else None,
        severity=payload.severity,
        cvss_score=payload.cvss_score,
        cvss_vector=payload.cvss_vector.strip() if payload.cvss_vector else None,
        cwe_ids=cwes,
        affected_vendors=normalize_string_list(payload.affected_vendors),
        affected_products=normalize_string_list(payload.affected_products),
        exploitation_status=payload.exploitation_status,
        is_kev=payload.is_kev,
        kev_due_date=payload.kev_due_date,
        remediation_status=payload.remediation_status,
        remediation_notes=payload.remediation_notes.strip() if payload.remediation_notes else None,
        source_name=source_name,
        source_reference_url=cleaned_url,
        published_at=payload.published_at,
        last_modified_at=payload.last_modified_at,
        confidence=payload.confidence,
        epistemic_label=payload.epistemic_label,
        classification=payload.classification,
    )
    db.add(row)
    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="vulnerability.created",
        target_type="vulnerability",
        target_id=str(row.id),
        details={
            "cve_id": cve_id,
            "is_shared": payload.is_shared,
            "severity": payload.severity,
            "is_kev": payload.is_kev,
        },
    )
    db.commit()
    return row


def update_vulnerability(
    db: Session,
    *,
    row: Vulnerability,
    actor_org_id: UUID,
    actor_user_id: UUID,
    actor_role: str,
    payload: VulnerabilityUpdateRequest,
) -> Vulnerability:
    _assert_can_write_scope(actor_role, row.organization_id, actor_org_id)
    if payload.title is not None:
        cleaned = payload.title.strip()
        if not cleaned:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="title must not be blank.",
            )
        row.title = cleaned
    if payload.description is not None:
        row.description = payload.description.strip() or None
    if payload.severity is not None:
        row.severity = payload.severity
    if payload.cvss_score is not None:
        row.cvss_score = payload.cvss_score
    if payload.cvss_vector is not None:
        row.cvss_vector = payload.cvss_vector.strip() or None
    if payload.cwe_ids is not None:
        try:
            row.cwe_ids = validate_cwe_ids(payload.cwe_ids)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from None
    if payload.affected_vendors is not None:
        row.affected_vendors = normalize_string_list(payload.affected_vendors)
    if payload.affected_products is not None:
        row.affected_products = normalize_string_list(payload.affected_products)
    if payload.exploitation_status is not None:
        row.exploitation_status = payload.exploitation_status
    if payload.is_kev is not None:
        row.is_kev = payload.is_kev
    if payload.kev_due_date is not None:
        row.kev_due_date = payload.kev_due_date
    if payload.remediation_status is not None:
        row.remediation_status = payload.remediation_status
    if payload.remediation_notes is not None:
        row.remediation_notes = payload.remediation_notes.strip() or None
    if payload.source_reference_url is not None:
        row.source_reference_url = _clean_optional_url(payload.source_reference_url)
    if payload.published_at is not None:
        row.published_at = payload.published_at
    if payload.last_modified_at is not None:
        row.last_modified_at = payload.last_modified_at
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
        action="vulnerability.updated",
        target_type="vulnerability",
        target_id=str(row.id),
        details={"cve_id": row.cve_id, "remediation_status": row.remediation_status},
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


def add_vulnerability_link(
    db: Session,
    *,
    vuln: Vulnerability,
    actor_org_id: UUID,
    actor_user_id: UUID,
    actor_role: str,
    payload: VulnerabilityLinkCreateRequest,
) -> VulnerabilityLink:
    source_name = payload.source_name.strip()
    summary = payload.summary.strip()
    if not source_name or not summary:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="source_name and summary must not be blank.",
        )

    cleaned_url = _clean_optional_url(payload.source_reference_url)
    certin_id = _parse_optional_uuid(payload.certin_advisory_id, "certin_advisory_id")
    intel_id = _parse_optional_uuid(payload.intelligence_item_id, "intelligence_item_id")
    campaign_id = _parse_optional_uuid(payload.campaign_id, "campaign_id")
    actor_id = _parse_optional_uuid(payload.threat_actor_id, "threat_actor_id")
    malware_id = _parse_optional_uuid(payload.malware_id, "malware_id")
    ioc_id = _parse_optional_uuid(payload.ioc_id, "ioc_id")

    all_fks = {
        "certin_advisory": certin_id,
        "intel_item": intel_id,
        "campaign_link": campaign_id,
        "threat_actor_link": actor_id,
        "malware_link": malware_id,
        "ioc_link": ioc_id,
    }
    force_org_private = vuln.organization_id is not None

    if payload.link_type in all_fks:
        expected_id = all_fks[payload.link_type]
        others = [v for k, v in all_fks.items() if k != payload.link_type]
        if expected_id is None or any(x is not None for x in others):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"{payload.link_type} requires its matching target FK ID only.",
            )
        model_map = {
            "certin_advisory": CertInAdvisory,
            "intel_item": IntelligenceItem,
            "campaign_link": Campaign,
            "threat_actor_link": ThreatActor,
            "malware_link": MalwareFamily,
        }
        if payload.link_type == "ioc_link":
            target_obj = db.execute(
                select(IOC).where(IOC.id == expected_id).where(IOC.organization_id == actor_org_id)
            ).scalar_one_or_none()
            if target_obj is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Linked IOC not found in your organization.",
                )
            force_org_private = True
        else:
            model = model_map[payload.link_type]
            target_obj = db.execute(
                select(model)
                .where(model.id == expected_id)
                .where(
                    or_(
                        model.organization_id.is_(None),
                        model.organization_id == actor_org_id,
                    )
                )
            ).scalar_one_or_none()
            if target_obj is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Linked {payload.link_type} target not found.",
                )
            if target_obj.organization_id is not None:
                force_org_private = True
    else:
        if any(x is not None for x in all_fks.values()):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"{payload.link_type} must not include target FK IDs.",
            )

    if payload.is_shared and not force_org_private:
        if actor_role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only admins may attach shared vulnerability links.",
            )
        link_org_id: UUID | None = None
    else:
        link_org_id = actor_org_id

    lnk = VulnerabilityLink(
        organization_id=link_org_id,
        vulnerability_id=vuln.id,
        created_by_user_id=actor_user_id,
        link_type=payload.link_type,
        certin_advisory_id=certin_id,
        intelligence_item_id=intel_id,
        campaign_id=campaign_id,
        threat_actor_id=actor_id,
        malware_id=malware_id,
        ioc_id=ioc_id,
        source_name=source_name,
        source_reference_url=cleaned_url,
        summary=summary,
        confidence=payload.confidence,
        epistemic_label=payload.epistemic_label,
        observed_at=payload.observed_at,
    )
    db.add(lnk)
    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="vulnerability.link_added",
        target_type="vulnerability",
        target_id=str(vuln.id),
        details={
            "link_type": payload.link_type,
            "scoped_org_private": link_org_id is not None,
        },
    )
    db.commit()
    return lnk


def sync_vulnerabilities_from_sources(
    db: Session,
    *,
    actor_org_id: UUID,
    actor_user_id: UUID,
    actor_role: str,
    is_shared: bool = False,
) -> dict[str, object]:
    """Offline, idempotent CVE discovery across CERT-In, intel items, and campaigns."""
    if is_shared and actor_role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only admins may sync shared vulnerabilities from shared-only sources.",
        )
    target_org_id: UUID | None = None if is_shared else actor_org_id

    def _scope_clause(col: object) -> object:
        if is_shared:
            return col.is_(None)  # type: ignore[attr-defined]
        return or_(col.is_(None), col == actor_org_id)  # type: ignore[attr-defined]

    certin_rows = list(
        db.execute(
            select(CertInAdvisory).where(_scope_clause(CertInAdvisory.organization_id))  # type: ignore[arg-type]
        )
        .scalars()
        .all()
    )
    intel_rows = list(
        db.execute(
            select(IntelligenceItem).where(_scope_clause(IntelligenceItem.organization_id))  # type: ignore[arg-type]
        )
        .scalars()
        .all()
    )
    campaign_rows = list(
        db.execute(
            select(Campaign).where(_scope_clause(Campaign.organization_id))  # type: ignore[arg-type]
        )
        .scalars()
        .all()
    )

    existing_vulns = list(
        db.execute(
            select(Vulnerability).where(
                Vulnerability.organization_id.is_(None)
                if is_shared
                else Vulnerability.organization_id == actor_org_id
            )
        )
        .scalars()
        .all()
    )
    vuln_by_cve: dict[str, Vulnerability] = {v.cve_id.upper(): v for v in existing_vulns}

    existing_links = list(
        db.execute(
            select(VulnerabilityLink).where(
                VulnerabilityLink.organization_id.is_(None)
                if is_shared
                else VulnerabilityLink.organization_id == actor_org_id
            )
        )
        .scalars()
        .all()
    )
    seen_link_keys: set[tuple[UUID, str, UUID | None]] = set()
    for el in existing_links:
        fk = el.certin_advisory_id or el.intelligence_item_id or el.campaign_id
        seen_link_keys.add((el.vulnerability_id, el.link_type, fk))

    discovered: set[str] = set()
    vulns_created = 0
    vulns_existing = 0
    links_created = 0
    links_skipped = 0

    def _get_or_create_vuln(
        raw_cve: str,
        *,
        title_hint: str,
        source_name: str,
        source_url: str | None,
        published_at: object,
        severity: str = "unknown",
    ) -> Vulnerability | None:
        nonlocal vulns_created, vulns_existing
        try:
            cve = normalize_cve_id(raw_cve)
        except ValueError:
            return None
        discovered.add(cve)
        if cve in vuln_by_cve:
            vulns_existing += 1
            return vuln_by_cve[cve]
        new_v = Vulnerability(
            organization_id=target_org_id,
            created_by_user_id=actor_user_id,
            cve_id=cve,
            title=title_hint[:240] if title_hint.strip() else f"{cve} (discovered from source)",
            severity=severity
            if severity in {"critical", "high", "medium", "low", "info"}
            else "unknown",
            cvss_score=None,
            published_at=published_at,  # type: ignore[arg-type]
            source_name=source_name[:160],
            source_reference_url=source_url,
            confidence=50,
            epistemic_label="source_claim",
            classification="tlp_green",
        )
        db.add(new_v)
        db.flush()
        vuln_by_cve[cve] = new_v
        vulns_created += 1
        return new_v

    def _ensure_link(
        vuln: Vulnerability,
        link_type: str,
        target_id: UUID,
        *,
        source_name: str,
        source_url: str | None,
        summary: str,
    ) -> None:
        nonlocal links_created, links_skipped
        key = (vuln.id, link_type, target_id)
        if key in seen_link_keys:
            links_skipped += 1
            return
        seen_link_keys.add(key)
        db.add(
            VulnerabilityLink(
                organization_id=target_org_id,
                vulnerability_id=vuln.id,
                created_by_user_id=actor_user_id,
                link_type=link_type,
                certin_advisory_id=target_id if link_type == "certin_advisory" else None,
                intelligence_item_id=target_id if link_type == "intel_item" else None,
                campaign_id=target_id if link_type == "campaign_link" else None,
                source_name=source_name[:160],
                source_reference_url=source_url,
                summary=summary,
                confidence=50,
                epistemic_label="source_claim",
            )
        )
        links_created += 1

    for adv in certin_rows:
        for raw_cve in adv.cve_ids or []:
            v = _get_or_create_vuln(
                str(raw_cve),
                title_hint=adv.title,
                source_name=f"CERT-In ({adv.advisory_id})",
                source_url=adv.original_url,
                published_at=adv.published_at,
                severity=adv.severity,
            )
            if v is not None:
                _ensure_link(
                    v,
                    "certin_advisory",
                    adv.id,
                    source_name=f"CERT-In ({adv.advisory_id})",
                    source_url=adv.original_url,
                    summary=f"CVE referenced in CERT-In advisory {adv.advisory_id}: {adv.title}",
                )

    for it in intel_rows:
        for raw_cve in it.cve_ids or []:
            v = _get_or_create_vuln(
                str(raw_cve),
                title_hint=it.title,
                source_name=it.source_name_snapshot,
                source_url=it.canonical_url,
                published_at=it.published_at,
                severity=it.severity_hint,
            )
            if v is not None:
                _ensure_link(
                    v,
                    "intel_item",
                    it.id,
                    source_name=it.source_name_snapshot,
                    source_url=it.canonical_url,
                    summary=f"CVE referenced in intel item: {it.title}",
                )

    for camp in campaign_rows:
        for raw_cve in camp.cve_ids or []:
            v = _get_or_create_vuln(
                str(raw_cve),
                title_hint=f"{str(raw_cve).upper()} (referenced in {camp.name})",
                source_name=f"Campaign: {camp.name}",
                source_url=None,
                published_at=None,
            )
            if v is not None:
                _ensure_link(
                    v,
                    "campaign_link",
                    camp.id,
                    source_name=f"Campaign: {camp.name}",
                    source_url=None,
                    summary=f"CVE associated with campaign '{camp.name}'.",
                )

    result = {
        "cves_discovered": len(discovered),
        "vulnerabilities_created": vulns_created,
        "vulnerabilities_existing": vulns_existing,
        "links_created": links_created,
        "links_skipped": links_skipped,
        "is_shared": is_shared,
    }
    record_audit_event(
        db,
        organization_id=actor_org_id,
        actor_user_id=actor_user_id,
        action="vulnerability.sync_completed",
        target_type="vulnerability",
        target_id=None,
        details=result,
    )
    db.commit()
    return result


def build_vuln_limitations(vuln: Vulnerability, link_count: int) -> list[str]:
    out: list[str] = []
    if vuln.cvss_score is None:
        out.append("CVSS score is not provided; severity should not be assumed from missing data.")
    if vuln.published_at is None:
        out.append("Publication date is not provided (never fabricated).")
    if link_count == 0:
        out.append(
            "No provenance-backed advisory, campaign, actor, malware, or IOC links are attached."
        )
    return out


def compute_vuln_facets(rows: list[Vulnerability], total_links: int) -> dict[str, object]:
    by_sev = Counter(v.severity for v in rows)
    by_exp = Counter(v.exploitation_status for v in rows)
    by_rem = Counter(v.remediation_status for v in rows)
    kev_count = sum(1 for v in rows if v.is_kev)
    return {
        "by_severity": dict(sorted(by_sev.items())),
        "by_exploitation_status": dict(sorted(by_exp.items())),
        "by_remediation_status": dict(sorted(by_rem.items())),
        "kev_count": kev_count,
        "total_links": total_links,
    }
