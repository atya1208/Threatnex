from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    IOC,
    Campaign,
    CertInAdvisory,
    HuntCase,
    HuntEdge,
    HuntEvidence,
    HuntNode,
    IntelligenceItem,
    IOCEnrichmentRecord,
    IOCRiskAssessment,
    MalwareFamily,
    ThreatActor,
    Vulnerability,
)
from app.modules.reports.templates import ReportTemplateSpec, build_default_sections

NOT_ESTABLISHED = "Not Established / Not Available"


def _fmt_dt(val: datetime | None) -> str:
    return val.isoformat() if val is not None else NOT_ESTABLISHED


def _fmt_list(values: list[str] | None) -> str:
    cleaned = [str(v).strip() for v in (values or []) if str(v).strip()]
    return ", ".join(cleaned) if cleaned else NOT_ESTABLISHED


def _apply_body(sections: list[dict[str, object]], key: str, body: str) -> None:
    for sec in sections:
        if sec.get("key") == key:
            sec["body"] = body
            return
    if sections:
        existing = str(sections[0].get("body") or "")
        if existing == NOT_ESTABLISHED:
            sections[0]["body"] = body
        else:
            sections[0]["body"] = f"{existing}\n\n{body}"


def assemble_from_context(
    db: Session,
    *,
    org_id: UUID,
    template: ReportTemplateSpec,
    context_type: str,
    context_id: UUID | None,
    fallback_title: str | None,
) -> tuple[str, list[dict[str, object]], list[dict[str, object]]]:
    """Read-only grounded auto-population from visible M12-M27 records.

    Returns (title, sections, evidence_specs). Never fabricates missing facts.
    """
    sections = build_default_sections(template)
    evidence_specs: list[dict[str, object]] = []
    now = datetime.now(UTC)

    def _add_ev(
        *,
        entity_type: str,
        fk_col: str | None,
        fk_val: UUID | None,
        title: str,
        source_name: str,
        ref_url: str | None = None,
        defanged: str | None = None,
        observed_at: datetime | None = None,
        collected_at: datetime | None = None,
        epistemic: str = "source_claim",
        confidence: int = 50,
        excerpt: str | None = None,
    ) -> None:
        idx = len(evidence_specs) + 1
        evidence_specs.append(
            {
                "citation_key": f"E-{idx:02d}",
                "entity_type": entity_type,
                "fk_col": fk_col,
                "fk_val": fk_val,
                "title_snapshot": title[:500] or NOT_ESTABLISHED,
                "source_name_snapshot": source_name[:160] or "Internal Record",
                "reference_url_snapshot": ref_url,
                "defanged_indicator_snapshot": defanged,
                "observed_at_snapshot": observed_at,
                "collected_at_snapshot": collected_at or now,
                "epistemic_label": epistemic,
                "confidence": int(confidence),
                "excerpt": excerpt,
            }
        )

    if context_type == "blank" or context_id is None:
        title = fallback_title or f"{template.name} Draft"
        return title, sections, evidence_specs

    if context_type == "hunt_case":
        case = db.execute(
            select(HuntCase)
            .where(HuntCase.id == context_id)
            .where(HuntCase.organization_id == org_id)
        ).scalar_one_or_none()
        if case is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Source hunt case not found."
            )
        nodes = list(
            db.execute(select(HuntNode).where(HuntNode.case_id == case.id)).scalars().all()
        )
        edges = list(
            db.execute(select(HuntEdge).where(HuntEdge.case_id == case.id)).scalars().all()
        )
        ev_items = list(
            db.execute(select(HuntEvidence).where(HuntEvidence.case_id == case.id)).scalars().all()
        )
        for ev in ev_items:
            _add_ev(
                entity_type="analyst_note",
                fk_col=None,
                fk_val=None,
                title=f"{case.case_code}: {ev.title}",
                source_name=ev.source_name,
                ref_url=ev.reference_url,
                defanged=ev.defanged_indicator,
                observed_at=ev.observed_at,
                collected_at=ev.collected_at,
                epistemic=ev.epistemic_label,
                confidence=ev.confidence,
                excerpt=ev.summary,
            )
        node_lines = [
            f"- [{n.node_type}] {n.defanged_value or n.label} ({n.epistemic_label})" for n in nodes
        ]
        edge_lines = [
            f"- {e.relation_type} ({'HYPOTHESIS' if e.is_hypothesis else 'SOURCE-BACKED'})"
            for e in edges
        ]
        title = fallback_title or f"{template.name}: {case.case_code} — {case.title}"
        _apply_body(
            sections,
            "exec_summary",
            f"Hunt case {case.case_code}: {case.title}. Status: {case.status}. "
            f"Priority: {case.priority}. Hypothesis: {case.hypothesis or NOT_ESTABLISHED}.",
        )
        _apply_body(
            sections,
            "findings",
            "Nodes:\n"
            + ("\n".join(node_lines) if node_lines else NOT_ESTABLISHED)
            + "\n\nRelationships:\n"
            + ("\n".join(edge_lines) if edge_lines else NOT_ESTABLISHED),
        )
        return title, sections, evidence_specs

    if context_type == "ioc":
        ioc = db.execute(
            select(IOC).where(IOC.id == context_id).where(IOC.organization_id == org_id)
        ).scalar_one_or_none()
        if ioc is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Source IOC not found."
            )
        enr_rows = list(
            db.execute(
                select(IOCEnrichmentRecord)
                .where(IOCEnrichmentRecord.organization_id == org_id)
                .where(IOCEnrichmentRecord.ioc_id == ioc.id)
                .order_by(IOCEnrichmentRecord.queried_at.desc())
                .limit(10)
            )
            .scalars()
            .all()
        )
        risk = db.execute(
            select(IOCRiskAssessment)
            .where(IOCRiskAssessment.organization_id == org_id)
            .where(IOCRiskAssessment.ioc_id == ioc.id)
            .order_by(IOCRiskAssessment.assessed_at.desc())
            .limit(1)
        ).scalar_one_or_none()

        _add_ev(
            entity_type="ioc",
            fk_col="ioc_id",
            fk_val=ioc.id,
            title=f"{ioc.ioc_type.upper()}: {ioc.defanged_value}",
            source_name=ioc.source_name,
            ref_url=ioc.source_reference_url,
            defanged=ioc.defanged_value,
            observed_at=ioc.first_seen_at,
            collected_at=ioc.created_at,
            epistemic=ioc.epistemic_label,
            confidence=ioc.confidence,
            excerpt=ioc.description,
        )
        title = fallback_title or f"{template.name}: {ioc.defanged_value}"
        _apply_body(
            sections,
            "exec_summary",
            (
                f"Grounded indicator dossier for {ioc.ioc_type.upper()} "
                f"{ioc.defanged_value} [E-01]."
                f" Status: {ioc.status}. Severity: {ioc.severity}."
                f" First Seen: {_fmt_dt(ioc.first_seen_at)}."
            ),
        )
        _apply_body(
            sections,
            "indicator_profile",
            (
                f"Defanged Value: {ioc.defanged_value}\n"
                f"Type: {ioc.ioc_type} | Subtype: {ioc.ioc_subtype or NOT_ESTABLISHED}\n"
                f"Network Scope: {ioc.network_scope} | Routable: "
                f"{ioc.is_routable if ioc.is_routable is not None else NOT_ESTABLISHED}\n"
                f"Sightings: {ioc.sighting_count} | Last Seen: {_fmt_dt(ioc.last_seen_at)}"
            ),
        )
        if enr_rows:
            enr_lines = [
                f"- {r.provider}: {r.status} — {r.summary or NOT_ESTABLISHED}" for r in enr_rows
            ]
            _apply_body(sections, "enrichment", "\n".join(enr_lines))
        else:
            _apply_body(sections, "enrichment", NOT_ESTABLISHED)

        if risk is not None:
            score_txt = (
                str(risk.risk_score)
                if risk.risk_score is not None
                else "Not Scored (Insufficient Evidence)"
            )
            _apply_body(
                sections,
                "risk_rationale",
                f"Risk Band: {risk.risk_band} | Score: {score_txt} | "
                f"Confidence: {risk.confidence}% | Completeness: {risk.data_completeness}",
            )
        else:
            _apply_body(sections, "risk_rationale", NOT_ESTABLISHED)
        return title, sections, evidence_specs

    if context_type == "threat_actor":
        actor = db.execute(
            select(ThreatActor)
            .where(ThreatActor.id == context_id)
            .where(
                or_(ThreatActor.organization_id.is_(None), ThreatActor.organization_id == org_id)
            )
        ).scalar_one_or_none()
        if actor is None:
            raise HTTPException(status_code=404, detail="Source threat actor not found.")
        _add_ev(
            entity_type="threat_actor",
            fk_col="threat_actor_id",
            fk_val=actor.id,
            title=f"Threat Actor: {actor.name} ({actor.slug})",
            source_name="THREATNEX M24 Registry",
            observed_at=actor.first_seen_at,
            collected_at=actor.created_at,
            epistemic=actor.epistemic_label,
            confidence=actor.attribution_confidence,
            excerpt=actor.description,
        )
        title = fallback_title or f"{template.name}: {actor.name}"
        _apply_body(
            sections,
            "exec_summary",
            f"Threat actor profile for {actor.name} [E-01]. Type: {actor.actor_type}. "
            f"Activity: {actor.activity_status}. Attribution Confidence: "
            f"{actor.attribution_confidence}%.",
        )
        _apply_body(
            sections,
            "identity",
            f"Aliases: {_fmt_list(actor.aliases)}\n"
            f"Suspected Origin: {actor.suspected_origin or NOT_ESTABLISHED}\n"
            f"Motivation: {actor.primary_motivation}\n"
            f"Target Sectors: {_fmt_list(actor.target_sectors)}\n"
            f"Target Regions: {_fmt_list(actor.target_regions)}",
        )
        _apply_body(sections, "ttps", f"MITRE ATT&CK: {_fmt_list(actor.mitre_techniques)}")
        return title, sections, evidence_specs

    if context_type == "malware":
        mw = db.execute(
            select(MalwareFamily)
            .where(MalwareFamily.id == context_id)
            .where(
                or_(
                    MalwareFamily.organization_id.is_(None),
                    MalwareFamily.organization_id == org_id,
                )
            )
        ).scalar_one_or_none()
        if mw is None:
            raise HTTPException(status_code=404, detail="Source malware family not found.")
        _add_ev(
            entity_type="malware",
            fk_col="malware_id",
            fk_val=mw.id,
            title=f"Malware Family: {mw.name} ({mw.slug})",
            source_name="THREATNEX M25 Registry",
            observed_at=mw.first_seen_at,
            collected_at=mw.created_at,
            epistemic=mw.epistemic_label,
            confidence=mw.confidence,
            excerpt=mw.description,
        )
        title = fallback_title or f"{template.name}: {mw.name}"
        _apply_body(
            sections,
            "exec_summary",
            f"Malware intelligence dossier for {mw.name} [E-01]. Type: {mw.malware_type}. "
            f"Activity: {mw.activity_status}.",
        )
        _apply_body(
            sections,
            "overview",
            f"Aliases: {_fmt_list(mw.aliases)}\n"
            f"Target Platforms: {_fmt_list(mw.target_platforms)}\n"
            f"MITRE ATT&CK: {_fmt_list(mw.mitre_techniques)}",
        )
        _apply_body(
            sections,
            "capabilities",
            f"Capabilities: {_fmt_list(mw.capabilities)}\nBehaviours: {_fmt_list(mw.behaviours)}",
        )
        return title, sections, evidence_specs

    if context_type == "campaign":
        camp = db.execute(
            select(Campaign)
            .where(Campaign.id == context_id)
            .where(or_(Campaign.organization_id.is_(None), Campaign.organization_id == org_id))
        ).scalar_one_or_none()
        if camp is None:
            raise HTTPException(status_code=404, detail="Source campaign not found.")
        _add_ev(
            entity_type="campaign",
            fk_col="campaign_id",
            fk_val=camp.id,
            title=f"Campaign: {camp.name} ({camp.slug})",
            source_name="THREATNEX M26 Registry",
            observed_at=camp.first_observed_at,
            collected_at=camp.created_at,
            epistemic=camp.epistemic_label,
            confidence=camp.confidence,
            excerpt=camp.description or camp.objective,
        )
        title = fallback_title or f"{template.name}: {camp.name}"
        _apply_body(
            sections,
            "exec_summary",
            f"Campaign assessment for {camp.name} [E-01]. Type: {camp.campaign_type}. "
            f"Status: {camp.status}. First Observed: {_fmt_dt(camp.first_observed_at)}. "
            f"Last Observed: {_fmt_dt(camp.last_observed_at)}.",
        )
        _apply_body(
            sections,
            "kill_chain",
            f"Objective: {camp.objective or NOT_ESTABLISHED}\n"
            f"Target Sectors: {_fmt_list(camp.target_sectors)}\n"
            f"Target Regions: {_fmt_list(camp.target_regions)}\n"
            f"Related CVEs: {_fmt_list(camp.cve_ids)}\n"
            f"MITRE ATT&CK: {_fmt_list(camp.mitre_techniques)}",
        )
        return title, sections, evidence_specs

    if context_type == "vulnerability":
        vuln = db.execute(
            select(Vulnerability)
            .where(Vulnerability.id == context_id)
            .where(
                or_(
                    Vulnerability.organization_id.is_(None),
                    Vulnerability.organization_id == org_id,
                )
            )
        ).scalar_one_or_none()
        if vuln is None:
            raise HTTPException(status_code=404, detail="Source vulnerability not found.")
        _add_ev(
            entity_type="vulnerability",
            fk_col="vulnerability_id",
            fk_val=vuln.id,
            title=f"{vuln.cve_id}: {vuln.title}",
            source_name=vuln.source_name,
            ref_url=vuln.source_reference_url,
            observed_at=vuln.published_at,
            collected_at=vuln.created_at,
            epistemic=vuln.epistemic_label,
            confidence=vuln.confidence,
            excerpt=vuln.description,
        )
        cvss_str = f"{vuln.cvss_score:.1f}" if vuln.cvss_score is not None else NOT_ESTABLISHED
        title = fallback_title or f"{template.name}: {vuln.cve_id}"
        _apply_body(
            sections,
            "exec_summary",
            f"Vulnerability report for {vuln.cve_id} [E-01]. Severity: {vuln.severity}. "
            f"CVSS: {cvss_str}. KEV: {'Yes' if vuln.is_kev else 'No'}. "
            f"Published: {_fmt_dt(vuln.published_at)}.",
        )
        _apply_body(
            sections,
            "cve_overview",
            f"Title: {vuln.title}\n"
            f"CVSS Vector: {vuln.cvss_vector or NOT_ESTABLISHED}\n"
            f"CWE IDs: {_fmt_list(vuln.cwe_ids)}\n"
            f"Vendors: {_fmt_list(vuln.affected_vendors)}\n"
            f"Products: {_fmt_list(vuln.affected_products)}",
        )
        _apply_body(
            sections,
            "exploitation",
            f"Exploitation Status: {vuln.exploitation_status}\n"
            f"KEV Due Date: {_fmt_dt(vuln.kev_due_date)}",
        )
        _apply_body(
            sections,
            "remediation",
            f"Remediation Status: {vuln.remediation_status}\n"
            f"Notes: {vuln.remediation_notes or NOT_ESTABLISHED}",
        )
        return title, sections, evidence_specs

    if context_type == "certin_advisory":
        adv = db.execute(
            select(CertInAdvisory)
            .where(CertInAdvisory.id == context_id)
            .where(
                or_(
                    CertInAdvisory.organization_id.is_(None),
                    CertInAdvisory.organization_id == org_id,
                )
            )
        ).scalar_one_or_none()
        if adv is None:
            raise HTTPException(status_code=404, detail="Source CERT-In advisory not found.")
        _add_ev(
            entity_type="certin_advisory",
            fk_col="certin_advisory_id",
            fk_val=adv.id,
            title=f"{adv.advisory_id}: {adv.title}",
            source_name="CERT-In",
            ref_url=adv.original_url,
            observed_at=adv.published_at,
            collected_at=adv.collected_at,
            epistemic=adv.epistemic_label,
            confidence=75,
            excerpt=adv.summary,
        )
        title = fallback_title or f"{template.name}: {adv.advisory_id}"
        _apply_body(
            sections,
            "exec_summary",
            f"CERT-In advisory {adv.advisory_id} [E-01]. Severity: {adv.severity}. "
            f"Published: {_fmt_dt(adv.published_at)}.",
        )
        _apply_body(sections, "affected", _fmt_list(adv.affected_software))
        _apply_body(
            sections,
            "technical_detail",
            f"Summary: {adv.summary or NOT_ESTABLISHED}\nCVEs: {_fmt_list(adv.cve_ids)}",
        )
        return title, sections, evidence_specs

    if context_type == "intel_item":
        item = db.execute(
            select(IntelligenceItem)
            .where(IntelligenceItem.id == context_id)
            .where(
                or_(
                    IntelligenceItem.organization_id.is_(None),
                    IntelligenceItem.organization_id == org_id,
                )
            )
        ).scalar_one_or_none()
        if item is None:
            raise HTTPException(status_code=404, detail="Source intelligence item not found.")
        _add_ev(
            entity_type="intel_item",
            fk_col="intelligence_item_id",
            fk_val=item.id,
            title=item.title,
            source_name=item.source_name_snapshot,
            ref_url=item.canonical_url,
            observed_at=item.published_at,
            collected_at=item.collected_at,
            epistemic=item.epistemic_label,
            confidence=55,
            excerpt=item.summary,
        )
        title = fallback_title or f"{template.name}: {item.title[:160]}"
        _apply_body(
            sections,
            "exec_summary",
            f"Intelligence item '{item.title}' from {item.source_name_snapshot} [E-01]. "
            f"Published: {_fmt_dt(item.published_at)}. Severity hint: {item.severity_hint}.",
        )
        return title, sections, evidence_specs

    return fallback_title or f"{template.name} Draft", sections, evidence_specs
