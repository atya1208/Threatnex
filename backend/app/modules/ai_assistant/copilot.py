from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import AIAssistantRun, ThreatReport, User
from app.modules.ai_assistant.assessment import ATTRIBUTION_CAVEAT
from app.modules.reports.schemas import ReportForkRequest
from app.modules.reports.service import _ensure_mutable, _next_report_number, fork_report
from app.modules.users.audit import record_audit_event
from app.modules.users.granular_rbac import can_access_record, has_module_action

AI_DRAFT_BANNER = "AI Draft — Needs Analyst Review"
COPILOT_MODES: tuple[str, ...] = (
    "plain_english_briefing",
    "technical_assessment",
    "actor_malware_summary",
    "campaign_analysis",
    "mitre_attack_suggestions",
)


def _flatten_iocs(extracted: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for bucket, vals in (extracted or {}).items():
        if isinstance(vals, list):
            for v in vals:
                if isinstance(v, str) and v.strip():
                    out.append(f"{bucket}: {v.strip()}")
    return out


def build_copilot_output(
    *,
    mode: str = "plain_english_briefing",
    cti_assessment: dict[str, Any],
    evidence_grounded: dict[str, Any],
    citations: list[dict[str, object]],
    extracted_iocs_defanged: dict[str, Any] | None = None,
    draft_attack_candidates: list[dict[str, Any]] | None = None,
) -> dict[str, object]:
    """Build deterministic v1.2.5 Research Assistant & Report Copilot draft sections."""
    active_mode = mode if mode in COPILOT_MODES else "plain_english_briefing"
    cite_refs = [f"S{idx + 1}" for idx in range(len(citations))]
    cite_lines = [
        f"- [S{idx + 1}] {c.get('label') or c.get('source_name')}"
        + (f" ({c.get('observed_at')})" if c.get("observed_at") else "")
        for idx, c in enumerate(citations)
    ]
    key_judgement = str(
        cti_assessment.get("key_judgement") or "Not Established / Insufficient Evidence"
    )
    india_rel = cti_assessment.get("india_relevance") or {}
    conf = cti_assessment.get("confidence") or {}
    gaps = list(cti_assessment.get("intelligence_gaps") or [])
    facts = list(evidence_grounded.get("verified_facts") or [])
    claims = list(evidence_grounded.get("source_reported_claims") or [])
    flat_iocs = _flatten_iocs(extracted_iocs_defanged or {})

    mitre_suggestions = [
        {
            "technique_id": str(c.get("technique_id")),
            "name": str(c.get("name") or "Unmapped technique"),
            "review_label": AI_DRAFT_BANNER,
            "source_refs": cite_refs or ["INPUT"],
        }
        for c in (draft_attack_candidates or [])
        if c.get("technique_id")
    ]

    mode_intro = {
        "plain_english_briefing": (
            "Executive Plain-English Summary: Concise overview for senior/government review."
        ),
        "technical_assessment": (
            "Technical Assessment: Infrastructure, indicators, TTPs, and analytical caveats."
        ),
        "actor_malware_summary": (
            "Actor/Malware Summary: Strictly limited to attached evidence "
            "(no unbacked attribution)."
        ),
        "campaign_analysis": (
            "Campaign Analysis: Timeline, pivots, and separation of observed vs. inferred linkage."
        ),
        "mitre_attack_suggestions": (
            "MITRE ATT&CK Draft Suggestions: Candidate techniques requiring analyst validation."
        ),
    }[active_mode]

    facts_lines = [f"- [FACT] {f.get('statement')}" for f in facts[:15]]
    claim_lines = [f"- [CLAIM] {c.get('statement')}" for c in claims[:15]]
    gap_lines = [f"- {g}" for g in gaps[:10]] or ["- No major intelligence gaps recorded."]
    mitre_lines = [
        f"- {m['technique_id']}: {m['name']} ({AI_DRAFT_BANNER})" for m in mitre_suggestions
    ] or ["- Not Established / No explicit ATT&CK technique IDs in supplied context."]

    sections: list[dict[str, object]] = [
        {
            "key": "executive_summary",
            "heading": "Executive Summary & Key Judgement",
            "epistemic_label": "hypothesis",
            "body": f"{AI_DRAFT_BANNER}\n{mode_intro}\n\nKey Judgement: {key_judgement}",
        },
        {
            "key": "india_regional_relevance",
            "heading": "India & Regional Relevance",
            "epistemic_label": "analyst_assessment",
            "body": (
                f"Geo Tier: {india_rel.get('geo_tier', 'P3_GLOBAL')} | "
                f"Status: {india_rel.get('relevance_status', 'unknown_insufficient_evidence')}\n"
                f"Primary Country: {india_rel.get('primary_affected_country', 'Not Established')}\n"
                f"{india_rel.get('assessment_summary', '')}\n\n"
                f"{india_rel.get('attribution_caveat', ATTRIBUTION_CAVEAT)}"
            ).strip(),
        },
        {
            "key": "facts_vs_claims",
            "heading": "Facts vs. Source-Reported Claims",
            "epistemic_label": "observed_fact",
            "body": "\n".join(facts_lines + claim_lines)
            or "Not Established / Insufficient Evidence.",
        },
        {
            "key": "evidence_defanged_iocs",
            "heading": "Evidence & Defanged IOCs",
            "epistemic_label": "observed_fact",
            "body": "\n".join(
                (flat_iocs or ["No defanged IOCs extracted from supplied context."])
                + (["\nSources:\n" + "\n".join(cite_lines)] if cite_lines else [])
            ),
        },
        {
            "key": "mitre_attack_draft",
            "heading": "MITRE ATT&CK Draft Mapping",
            "epistemic_label": "hypothesis",
            "body": "\n".join(mitre_lines),
        },
        {
            "key": "confidence_and_gaps",
            "heading": "Confidence & Intelligence Gaps",
            "epistemic_label": "analyst_assessment",
            "body": (
                f"Confidence: {str(conf.get('level', 'low')).upper()} — "
                f"{conf.get('rationale', 'Insufficient grounded evidence.')}\n\n"
                "Intelligence Gaps:\n" + "\n".join(gap_lines)
            ),
        },
        {
            "key": "recommended_next_actions",
            "heading": "Recommended Next Actions",
            "epistemic_label": "hypothesis",
            "body": (
                "1. Validate all AI draft claims against primary telemetry before approval.\n"
                "2. Corroborate single-source advisories and confirm sector exposure.\n"
                "3. Keep IOCs defanged in external distributions and apply proper TLP handling."
            ),
        },
    ]

    return {
        "banner": AI_DRAFT_BANNER,
        "mode": active_mode,
        "mitre_suggestions": mitre_suggestions,
        "report_sections": sections,
    }


def apply_copilot_to_report(
    db: Session,
    *,
    org_id: UUID,
    actor_user: User,
    run: AIAssistantRun,
    report_id: UUID | None,
    fork_new_version: bool,
    mode: str | None = None,
    title: str | None = None,
) -> tuple[ThreatReport, bool, int]:
    """Apply copilot sections to a new draft, mutable draft, or forked approved version."""
    required_action = "create" if (report_id is None or fork_new_version) else "edit"
    if not has_module_action(db, actor_user, "reporting", required_action):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Missing reporting:{required_action} permission.",
        )

    copilot = (
        run.structured_output.get("copilot_output")
        if isinstance(run.structured_output, dict)
        else None
    )
    if not isinstance(copilot, dict) or not isinstance(copilot.get("report_sections"), list):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This AI run does not contain structured copilot_output sections.",
        )

    raw_sections = copilot["report_sections"]
    active_mode = mode or str(copilot.get("mode") or "plain_english_briefing")
    prepared_sections = [
        {
            "id": f"copilot-{str(run.id)[:8]}-{idx + 1}",
            "key": str(sec.get("key") or f"copilot_sec_{idx + 1}"),
            "heading": str(sec.get("heading") or "AI Draft Section")[:180],
            "body": str(sec.get("body") or "")[:20000],
            "epistemic_label": str(sec.get("epistemic_label") or "hypothesis"),
            "enabled": True,
            "order": idx,
        }
        for idx, sec in enumerate(raw_sections)
        if isinstance(sec, dict)
    ]

    forked = False
    if report_id is None:
        new_report = ThreatReport(
            id=uuid4(),
            organization_id=org_id,
            report_number=_next_report_number(db, org_id),
            template_key="plain_english_cti_briefing",
            title=(title or f"AI Draft Brief ({active_mode})")[:240],
            workflow_status="draft",
            version_number=1,
            classification=run.input_classification or "tlp_amber",
            confidence=50,
            epistemic_label="hypothesis",
            source_context_type="blank",
            sections=prepared_sections,
            author_user_id=actor_user.id,
            updated_at=datetime.now(UTC),
        )
        db.add(new_report)
        db.flush()
        target_report = new_report
    else:
        existing = db.execute(
            select(ThreatReport)
            .where(ThreatReport.id == report_id)
            .where(ThreatReport.organization_id == org_id)
        ).scalar_one_or_none()
        if existing is None:
            raise HTTPException(status_code=404, detail="Target report not found.")
        owner_id = getattr(existing, "author_user_id", None)
        vis = getattr(existing, "visibility", "org_wide") or "org_wide"
        if not can_access_record(
            db,
            actor_user,
            organization_id=org_id,
            entity_type="threat_report",
            entity_id=existing.id,
            owner_user_id=owner_id,
            visibility=vis,
            require_edit=not fork_new_version,
        ):
            raise HTTPException(status_code=404, detail="Target report not found.")

        if existing.workflow_status in ("approved", "superseded"):
            if not fork_new_version:
                _ensure_mutable(existing)  # raises 409 Conflict cleanly
            target_report = fork_report(
                db,
                report=existing,
                actor_user_id=actor_user.id,
                payload=ReportForkRequest(
                    change_summary=f"Forked for AI Copilot draft ({active_mode}).",
                    mark_parent_superseded=False,
                ),
            )
            forked = True
        else:
            target_report = existing

        base_sections = list(target_report.sections or [])
        offset = len(base_sections)
        for idx, sec in enumerate(prepared_sections):
            sec["order"] = offset + idx
            base_sections.append(sec)
        target_report.sections = base_sections
        db.flush()

    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user.id,
        action="ai.copilot_applied_to_report",
        target_type="threat_report",
        target_id=str(target_report.id),
        details={
            "run_id": str(run.id),
            "report_id": str(target_report.id),
            "version_number": target_report.version_number,
            "mode": active_mode,
            "forked": forked,
            "sections_added": len(prepared_sections),
        },
    )
    db.commit()
    return target_report, forked, len(prepared_sections)
