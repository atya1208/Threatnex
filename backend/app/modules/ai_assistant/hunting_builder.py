from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import AIAssistantRun, HuntCase, User
from app.modules.users.audit import record_audit_event
from app.modules.users.granular_rbac import can_access_record, has_module_action

AI_DRAFT_BANNER = "AI Draft — Needs Analyst Review"
VALIDATION_WARNING = "Untested — Validate in Lab/SIEM Before Production"
RULE_TYPES: tuple[str, ...] = ("sigma", "yara", "snort", "siem_query", "edr_query")


def _flatten_iocs(extracted: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for vals in (extracted or {}).values():
        if isinstance(vals, list):
            for v in vals:
                if isinstance(v, str) and v.strip():
                    out.append(v.strip())
    return out


def build_hunting_hypotheses(
    *,
    text: str,
    evidence_grounded: dict[str, Any],
    cti_assessment: dict[str, Any],
    citations: list[dict[str, object]],
    extracted_iocs_defanged: dict[str, Any] | None = None,
    draft_attack_candidates: list[dict[str, Any]] | None = None,
) -> dict[str, object]:
    """Build deterministic v1.2.6 HuntingHypothesisOutput grounded in evidence bundle."""
    cite_refs = [f"S{idx + 1}" for idx in range(len(citations))] or ["INPUT"]
    flat_iocs = _flatten_iocs(extracted_iocs_defanged or {})
    attack_cands = list(draft_attack_candidates or [])
    conf = cti_assessment.get("confidence") or {}
    conf_level = str(conf.get("level") or "low")
    if conf_level not in ("high", "medium", "low"):
        conf_level = "low"
    conf_rationale = str(
        conf.get("rationale") or "Grounded evidence limited; validate in lab telemetry."
    )

    gaps = list(evidence_grounded.get("intelligence_gaps") or [])
    if not attack_cands:
        gaps.append(
            "No explicit ATT&CK technique IDs supplied — behaviour mapping requires analyst input."
        )
    if not citations:
        gaps.append("No linked internal DB source records attached — telemetry scope incomplete.")

    mitre_list = [
        {
            "technique_id": str(c.get("technique_id")),
            "name": str(c.get("name") or "Unmapped technique"),
            "review_label": "AI Draft",
        }
        for c in attack_cands
        if c.get("technique_id")
    ]
    behaviour_label = (
        f"Suspicious activity involving {', '.join(str(m['technique_id']) for m in mitre_list[:4])}"
        if mitre_list
        else "Unconfirmed suspicious behaviour described in supplied context"
    )
    first_ioc = flat_iocs[0] if flat_iocs else "<NO_VERIFIED_IOC_SUPPLIED>"

    hypotheses: list[dict[str, object]] = [
        {
            "id": "H1",
            "title": "Behavioural Execution & C2 Validation Hypothesis",
            "statement": (
                f"{behaviour_label} may appear in endpoint or network telemetry "
                "requiring analyst correlation beyond static IOC matching."
            ),
            "observed_behaviours": [
                {"description": behaviour_label, "source_refs": cite_refs},
            ],
            "mitre_techniques": mitre_list,
            "required_telemetry": [
                "Sysmon Event ID 1 (Process Create) / Windows Security 4688",
                "Sysmon Event ID 3 (Network Connect) & EDR process tree",
                "DNS / Web Proxy outbound logs",
                "Cloud / Identity authentication logs (if SaaS or VPN scoped)",
            ],
            "pivots": [
                "Inspect parent-child process lineage around anomalous scripting or beacons.",
                "Pivot on destination ASN, JA3/TLS metadata, and recurring beacon intervals.",
                "Check neighbouring hosts for identical command-line patterns.",
            ],
            "false_positive_notes": [
                "Legitimate IT administration, software updaters, or security scanners.",
                "Shared CDN or proxy egress IPs may generate unrelated matches.",
            ],
            "validation_steps": [
                "Run scoped query over last 7-14 days in staging/read-only SIEM.",
                "Correlate any hits with asset criticality and change-management tickets.",
                "Escalate verified anomalies to Incident Response with preserved evidence.",
            ],
            "confidence": {"level": conf_level, "rationale": conf_rationale},
        }
    ]

    if flat_iocs:
        hypotheses.append(
            {
                "id": "H2",
                "title": "Historical Indicator Contact & Staging Check",
                "statement": (
                    f"Endpoints may have initiated prior communication or lookup involving "
                    f"observed defanged indicator(s) such as {first_ioc}."
                ),
                "observed_behaviours": [
                    {
                        "description": (
                            f"Observed defanged indicator(s): {', '.join(flat_iocs[:5])}"
                        ),
                        "source_refs": cite_refs,
                    }
                ],
                "mitre_techniques": mitre_list[:3],
                "required_telemetry": [
                    "DNS query/response logs",
                    "Firewall / Proxy egress logs",
                    "EDR network socket history",
                ],
                "pivots": [
                    "Check DNS TTL, first-seen date, and distinct internal source hosts.",
                    "Correlate outbound bytes and user-agent strings across affected assets.",
                ],
                "false_positive_notes": [
                    "Sinkholed domains, threat-intel researcher lookups, or sandboxes.",
                ],
                "validation_steps": [
                    "Search defanged indicator values in SIEM without opening live URLs.",
                    "Confirm whether traffic succeeded or was blocked at perimeter controls.",
                ],
                "confidence": {"level": conf_level, "rationale": conf_rationale},
            }
        )

    title_hint = (text.strip()[:60] or "Draft Hunt Behaviour").replace('"', "'")
    tids_str = " OR ".join(str(m["technique_id"]) for m in mitre_list[:4]) or "T1059"
    ioc_comment = ", ".join(flat_iocs[:5]) if flat_iocs else "none supplied"

    detection_drafts: list[dict[str, object]] = [
        {
            "rule_type": "sigma",
            "title": f"Draft Sigma — {title_hint}",
            "status": "draft_untested",
            "rationale": f"{AI_DRAFT_BANNER}. {VALIDATION_WARNING}.",
            "source_refs": cite_refs,
            "rule_body": (
                f"# {AI_DRAFT_BANNER}\n# {VALIDATION_WARNING}\n"
                f"title: Draft ThreatNEX Hunt - {title_hint}\n"
                "status: experimental\n"
                "logsource:\n  category: process_creation\n"
                "detection:\n  selection:\n"
                f"    CommandLine|contains:\n      - '{first_ioc}'\n"
                "  condition: selection\n"
                f"# Ref IOCs (defanged): {ioc_comment}\n"
            ),
        },
        {
            "rule_type": "yara",
            "title": f"Draft YARA — {title_hint}",
            "status": "draft_untested",
            "rationale": f"{AI_DRAFT_BANNER}. {VALIDATION_WARNING}.",
            "source_refs": cite_refs,
            "rule_body": (
                f"// {AI_DRAFT_BANNER} | {VALIDATION_WARNING}\n"
                "rule threatnex_draft_hunt_indicator {\n"
                "  meta:\n"
                '    status = "draft_untested"\n'
                f'    technique_hint = "{tids_str}"\n'
                "  strings:\n"
                f'    $s1 = "{first_ioc}" ascii wide\n'
                "  condition:\n"
                "    $s1\n"
                "}\n"
            ),
        },
        {
            "rule_type": "snort",
            "title": f"Draft Snort — {title_hint}",
            "status": "draft_untested",
            "rationale": f"{AI_DRAFT_BANNER}. {VALIDATION_WARNING}.",
            "source_refs": cite_refs,
            "rule_body": (
                f"# {AI_DRAFT_BANNER} | {VALIDATION_WARNING}\n"
                f'# Defanged reference only — tune before enabling:\n'
                f'# alert tcp any any -> any any (msg:"TNX Draft {title_hint}"; '
                f'content:"{first_ioc}"; sid:9900001; rev:1;)\n'
            ),
        },
        {
            "rule_type": "siem_query",
            "title": f"Draft SIEM Query — {title_hint}",
            "status": "draft_untested",
            "rationale": f"{AI_DRAFT_BANNER}. {VALIDATION_WARNING}.",
            "source_refs": cite_refs,
            "rule_body": (
                f"// {AI_DRAFT_BANNER} | {VALIDATION_WARNING}\n"
                "index=network OR index=endpoint\n"
                f'| search "{first_ioc}" OR "{tids_str}"\n'
                "| stats count min(_time) max(_time) by host, user, process_name\n"
            ),
        },
        {
            "rule_type": "edr_query",
            "title": f"Draft EDR Hunt Query — {title_hint}",
            "status": "draft_untested",
            "rationale": f"{AI_DRAFT_BANNER}. {VALIDATION_WARNING}.",
            "source_refs": cite_refs,
            "rule_body": (
                f"// {AI_DRAFT_BANNER} | {VALIDATION_WARNING}\n"
                "ProcessEvents\n"
                "| where Timestamp > ago(14d)\n"
                f'| where ProcessCommandLine contains "{first_ioc}"\n'
                "| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine\n"
            ),
        },
    ]

    return {
        "banner": AI_DRAFT_BANNER,
        "validation_warning": VALIDATION_WARNING,
        "hypotheses": hypotheses,
        "detection_drafts": detection_drafts,
        "intelligence_gaps": gaps,
    }


def _next_hunt_code(db: Session, org_id: UUID) -> str:
    year = datetime.now(UTC).year
    cnt = int(
        db.execute(
            select(func.count(HuntCase.id)).where(HuntCase.organization_id == org_id)
        ).scalar_one()
        or 0
    )
    return f"TNX-HUNT-{year}-{cnt + 1:04d}"


def link_run_to_hunt_case(
    db: Session,
    *,
    org_id: UUID,
    actor_user: User,
    run: AIAssistantRun,
    hunt_case_id: UUID | None,
    title: str | None = None,
) -> tuple[HuntCase, bool, int, int]:
    """Link AI hunting hypotheses & untested detection drafts to a HuntCase (M30-M35)."""
    required_action = "create" if hunt_case_id is None else "edit"
    if not has_module_action(db, actor_user, "hunting", required_action):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Missing hunting:{required_action} permission.",
        )

    hunting_out = (
        run.structured_output.get("hunting_output")
        if isinstance(run.structured_output, dict)
        else None
    )
    if not isinstance(hunting_out, dict):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This AI run does not contain structured hunting_output.",
        )

    hyps = list(hunting_out.get("hypotheses") or [])
    drafts = list(hunting_out.get("detection_drafts") or [])
    hyp_summary = "\n".join(
        f"[{h.get('id')}] {h.get('title')}: {h.get('statement')}"
        for h in hyps
        if isinstance(h, dict)
    )
    draft_artifacts = [
        {
            "rule_type": str(d.get("rule_type") or "sigma"),
            "title": str(d.get("title") or "Draft Rule"),
            "status": "draft_untested",
            "rule_body": str(d.get("rule_body") or ""),
            "source_run_id": str(run.id),
        }
        for d in drafts
        if isinstance(d, dict)
    ]

    created = False
    if hunt_case_id is None:
        case = HuntCase(
            id=uuid4(),
            organization_id=org_id,
            case_code=_next_hunt_code(db, org_id),
            title=(title or "AI Draft Hunting Hypothesis")[:240],
            hypothesis=(hyp_summary or AI_DRAFT_BANNER)[:4000],
            summary=f"{AI_DRAFT_BANNER} | {VALIDATION_WARNING}",
            status="open",
            priority="medium",
            classification=run.input_classification or "tlp_amber",
            detection_artifacts=draft_artifacts,
            owner_user_id=actor_user.id,
        )
        db.add(case)
        db.flush()
        created = True
    else:
        case = db.execute(
            select(HuntCase)
            .where(HuntCase.id == hunt_case_id)
            .where(HuntCase.organization_id == org_id)
        ).scalar_one_or_none()
        if case is None:
            raise HTTPException(status_code=404, detail="Target hunt case not found.")
        owner_id = getattr(case, "owner_user_id", None)
        vis = getattr(case, "visibility", "org_wide") or "org_wide"
        if not can_access_record(
            db,
            actor_user,
            organization_id=org_id,
            entity_type="hunt_case",
            entity_id=case.id,
            owner_user_id=owner_id,
            visibility=vis,
            require_edit=True,
        ):
            raise HTTPException(status_code=404, detail="Target hunt case not found.")
        existing_hyp = (case.hypothesis or "").strip()
        case.hypothesis = (
            f"{existing_hyp}\n\n{hyp_summary}".strip()[:4000]
            if existing_hyp
            else hyp_summary[:4000]
        )
        existing_artifacts = list(case.detection_artifacts or [])
        case.detection_artifacts = existing_artifacts + draft_artifacts
        db.flush()

    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user.id,
        action="ai.hunting_linked_to_case",
        target_type="hunt_case",
        target_id=str(case.id),
        details={
            "run_id": str(run.id),
            "hunt_case_id": str(case.id),
            "created": created,
            "hypothesis_count": len(hyps),
            "draft_rule_count": len(draft_artifacts),
        },
    )
    db.commit()
    return case, created, len(hyps), len(draft_artifacts)
