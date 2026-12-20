from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    TopicRecommendation,
    TopicRecommendationDecision,
    UserSettings,
)
from app.modules.bookmarks.schemas import BookmarkCreateRequest
from app.modules.bookmarks.service import create_bookmark
from app.modules.hunting.schemas import HuntCaseCreateRequest
from app.modules.hunting.service import create_case
from app.modules.recommendations.engine import ENGINE_VERSION, generate_candidates
from app.modules.recommendations.schemas import (
    DecisionRecordResponse,
    RecommendationFacets,
    RecommendationResponse,
    TriggerEntityResponse,
)
from app.modules.reports.schemas import ReportCreateRequest
from app.modules.reports.service import create_report
from app.modules.users.audit import record_audit_event

_LINKABLE_HUNT_TYPES = {
    "ioc",
    "threat_actor",
    "malware",
    "campaign",
    "vulnerability",
    "certin_advisory",
    "intel_item",
}
_LINKABLE_REPORT_TYPES = {
    "ioc",
    "threat_actor",
    "malware",
    "campaign",
    "vulnerability",
    "certin_advisory",
    "intel_item",
}


def serialize_recommendation(
    rec: TopicRecommendation,
    dec: TopicRecommendationDecision | None = None,
) -> RecommendationResponse:
    triggers = [
        TriggerEntityResponse(
            entity_type=str(t.get("entity_type", "unknown")),
            entity_id=str(t["entity_id"]) if t.get("entity_id") else None,
            label=str(t.get("label", "")),
            source_name=str(t.get("source_name", "Unknown")),
            reference_url=str(t["reference_url"]) if t.get("reference_url") else None,
            observed_at=str(t["observed_at"]) if t.get("observed_at") else None,
            defanged_value=str(t["defanged_value"]) if t.get("defanged_value") else None,
        )
        for t in (rec.trigger_entities or [])
        if isinstance(t, dict)
    ]
    breakdown = {
        str(k): int(v)
        for k, v in (rec.signal_breakdown or {}).items()
        if isinstance(v, (int, float))
    }
    return RecommendationResponse(
        id=str(rec.id),
        dedup_key=rec.dedup_key,
        category=rec.category,  # type: ignore[arg-type]
        title=rec.title,
        why_suggested=rec.why_suggested,
        relevance_score=int(rec.relevance_score),
        severity=rec.severity,  # type: ignore[arg-type]
        source_reliability=rec.source_reliability,
        confidence=int(rec.confidence),
        epistemic_label=rec.epistemic_label,  # type: ignore[arg-type]
        data_freshness=rec.data_freshness,  # type: ignore[arg-type]
        date_range_start=rec.date_range_start.isoformat() if rec.date_range_start else None,
        date_range_end=rec.date_range_end.isoformat() if rec.date_range_end else None,
        sectors=list(rec.sectors or []),
        regions=list(rec.regions or []),
        trigger_entities=triggers,
        suggested_questions=list(rec.suggested_questions or []),
        recommended_pivots=list(rec.recommended_pivots or []),
        recommended_template_key=rec.recommended_template_key,
        limitations=rec.limitations,
        signal_breakdown=breakdown,
        engine_version=rec.engine_version,
        generated_at=rec.generated_at.isoformat(),
        decision=(
            DecisionRecordResponse(
                decision=dec.decision,
                note=dec.note,
                user_id=str(dec.user_id) if dec.user_id else None,
                linked_hunt_case_id=(
                    str(dec.linked_hunt_case_id) if dec.linked_hunt_case_id else None
                ),
                linked_report_id=str(dec.linked_report_id) if dec.linked_report_id else None,
                linked_bookmark_id=str(dec.linked_bookmark_id) if dec.linked_bookmark_id else None,
                decided_at=dec.decided_at.isoformat(),
            )
            if dec is not None
            else None
        ),
    )


def generate_and_persist(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
    window_days: int = 30,
    focus_sectors: list[str] | None = None,
    focus_regions: list[str] | None = None,
) -> tuple[int, int, int, list[RecommendationResponse]]:
    """Run deterministic engine and idempotently upsert by (org_id, dedup_key)."""
    if focus_sectors is None or focus_regions is None:
        settings = db.execute(
            select(UserSettings).where(UserSettings.user_id == actor_user_id)
        ).scalar_one_or_none()
        if focus_sectors is None:
            focus_sectors = list(settings.preferred_sectors or []) if settings else []
        if focus_regions is None:
            focus_regions = list(settings.preferred_regions or []) if settings else []

    now = datetime.now(UTC)
    candidates, scanned = generate_candidates(
        db,
        org_id=org_id,
        window_days=window_days,
        focus_sectors=focus_sectors,
        focus_regions=focus_regions,
        now=now,
    )

    existing_rows = list(
        db.execute(select(TopicRecommendation).where(TopicRecommendation.organization_id == org_id))
        .scalars()
        .all()
    )
    existing_by_key = {r.dedup_key: r for r in existing_rows}
    dec_rows = list(
        db.execute(
            select(TopicRecommendationDecision).where(
                TopicRecommendationDecision.organization_id == org_id
            )
        )
        .scalars()
        .all()
    )
    dec_by_rec = {d.recommendation_id: d for d in dec_rows}

    created = 0
    updated = 0
    emitted: list[TopicRecommendation] = []
    for cand in candidates:
        row = existing_by_key.get(cand.dedup_key)
        if row is None:
            row = TopicRecommendation(
                organization_id=org_id,
                generated_by_user_id=actor_user_id,
                dedup_key=cand.dedup_key[:180],
                category=cand.category,
                title=cand.title[:240],
                why_suggested=cand.why_suggested,
                relevance_score=cand.relevance_score,
                severity=cand.severity,
                source_reliability=cand.source_reliability,
                confidence=min(cand.confidence, 90),
                epistemic_label=cand.epistemic_label,
                data_freshness=cand.data_freshness,
                date_range_start=cand.date_range_start,
                date_range_end=cand.date_range_end,
                sectors=cand.sectors,
                regions=cand.regions,
                trigger_entities=cand.trigger_entities,
                suggested_questions=cand.suggested_questions,
                recommended_pivots=cand.recommended_pivots,
                recommended_template_key=cand.recommended_template_key,
                limitations=cand.limitations,
                signal_breakdown=cand.signal_breakdown,
                engine_version=ENGINE_VERSION,
                generated_at=now,
            )
            db.add(row)
            db.flush()
            created += 1
        else:
            row.title = cand.title[:240]
            row.why_suggested = cand.why_suggested
            row.relevance_score = cand.relevance_score
            row.severity = cand.severity
            row.source_reliability = cand.source_reliability
            row.confidence = min(cand.confidence, 90)
            row.data_freshness = cand.data_freshness
            row.date_range_start = cand.date_range_start
            row.date_range_end = cand.date_range_end
            row.sectors = cand.sectors
            row.regions = cand.regions
            row.trigger_entities = cand.trigger_entities
            row.suggested_questions = cand.suggested_questions
            row.recommended_pivots = cand.recommended_pivots
            row.recommended_template_key = cand.recommended_template_key
            row.limitations = cand.limitations
            row.signal_breakdown = cand.signal_breakdown
            row.engine_version = ENGINE_VERSION
            row.generated_at = now
            row.generated_by_user_id = actor_user_id
            updated += 1
        emitted.append(row)

    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="recommendation.generated",
        target_type="topic_recommendation",
        target_id=None,
        details={
            "window_days": window_days,
            "scanned_records": scanned,
            "created_count": created,
            "updated_count": updated,
            "engine_version": ENGINE_VERSION,
        },
    )
    db.commit()
    return (
        scanned,
        created,
        updated,
        [serialize_recommendation(r, dec_by_rec.get(r.id)) for r in emitted],
    )


def compute_facets(
    rows: list[TopicRecommendation],
    dec_by_rec: dict[UUID, TopicRecommendationDecision],
) -> RecommendationFacets:
    cat_counts: Counter[str] = Counter()
    dec_counts: Counter[str] = Counter()
    fresh_counts: Counter[str] = Counter()
    for r in rows:
        cat_counts[r.category] += 1
        fresh_counts[r.data_freshness] += 1
        d = dec_by_rec.get(r.id)
        dec_counts[d.decision if d is not None else "new"] += 1
    active = sum(
        v
        for k, v in dec_counts.items()
        if k not in ("dismissed", "converted_to_hunt", "converted_to_report")
    )
    return RecommendationFacets(
        by_category=dict(cat_counts),
        by_decision=dict(dec_counts),
        by_freshness=dict(fresh_counts),
        total_active=active,
        total_accepted=dec_counts.get("accepted", 0),
        total_dismissed=dec_counts.get("dismissed", 0),
        total_bookmarked=dec_counts.get("bookmarked", 0),
        total_converted_to_hunt=dec_counts.get("converted_to_hunt", 0),
        total_converted_to_report=dec_counts.get("converted_to_report", 0),
    )


def upsert_decision(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
    rec: TopicRecommendation,
    decision: str,
    note: str | None = None,
    linked_hunt_case_id: UUID | None = None,
    linked_report_id: UUID | None = None,
    linked_bookmark_id: UUID | None = None,
) -> TopicRecommendationDecision:
    now = datetime.now(UTC)
    existing = db.execute(
        select(TopicRecommendationDecision)
        .where(TopicRecommendationDecision.organization_id == org_id)
        .where(TopicRecommendationDecision.recommendation_id == rec.id)
    ).scalar_one_or_none()
    if existing is None:
        existing = TopicRecommendationDecision(
            organization_id=org_id,
            recommendation_id=rec.id,
            user_id=actor_user_id,
            decision=decision,
            note=note.strip() if note else None,
            linked_hunt_case_id=linked_hunt_case_id,
            linked_report_id=linked_report_id,
            linked_bookmark_id=linked_bookmark_id,
            decided_at=now,
        )
        db.add(existing)
    else:
        existing.user_id = actor_user_id
        existing.decision = decision
        if note is not None:
            existing.note = note.strip() or None
        if linked_hunt_case_id is not None:
            existing.linked_hunt_case_id = linked_hunt_case_id
        if linked_report_id is not None:
            existing.linked_report_id = linked_report_id
        if linked_bookmark_id is not None:
            existing.linked_bookmark_id = linked_bookmark_id
        existing.decided_at = now
        existing.updated_at = now
    db.flush()
    return existing


def record_triage_decision(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
    rec: TopicRecommendation,
    decision: str,
    note: str | None,
) -> TopicRecommendationDecision:
    linked_bm_id: UUID | None = None
    if decision == "bookmarked":
        for trig in rec.trigger_entities or []:
            if not isinstance(trig, dict):
                continue
            et = str(trig.get("entity_type") or "")
            eid = trig.get("entity_id")
            if et in ("intel_item", "certin_advisory") and eid:
                try:
                    bm = create_bookmark(
                        db,
                        payload=BookmarkCreateRequest(
                            record_type=et,  # type: ignore[arg-type]
                            record_id=UUID(str(eid)),
                            annotation=note or rec.title,
                        ),
                        actor_org_id=org_id,
                        actor_user_id=actor_user_id,
                    )
                    linked_bm_id = bm.id
                except HTTPException as exc:
                    if exc.status_code not in (404, 409):
                        raise
                break

    dec = upsert_decision(
        db,
        org_id=org_id,
        actor_user_id=actor_user_id,
        rec=rec,
        decision=decision,
        note=note,
        linked_bookmark_id=linked_bm_id,
    )
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="recommendation.decided",
        target_type="topic_recommendation",
        target_id=str(rec.id),
        details={
            "decision": decision,
            "linked_bookmark_id": str(linked_bm_id) if linked_bm_id else None,
        },
    )
    db.commit()
    return dec


def convert_to_hunt(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
    rec: TopicRecommendation,
    title_override: str | None,
    note: str | None,
) -> tuple[TopicRecommendationDecision, UUID, str]:
    seed_type: str | None = None
    seed_id: str | None = None
    seed_label: str | None = None
    for trig in rec.trigger_entities or []:
        if not isinstance(trig, dict):
            continue
        et = str(trig.get("entity_type") or "")
        if et in _LINKABLE_HUNT_TYPES and trig.get("entity_id"):
            seed_type = et
            seed_id = str(trig["entity_id"])
            seed_label = str(trig.get("defanged_value") or trig.get("label") or "")[:240]
            break

    questions = "\n".join(f"- {q}" for q in (rec.suggested_questions or []))
    hyp = f"{rec.why_suggested}\n\n{questions}".strip() if questions else rec.why_suggested
    priority = rec.severity if rec.severity in ("low", "medium", "high", "critical") else "medium"

    case = create_case(
        db,
        org_id=org_id,
        actor_user_id=actor_user_id,
        payload=HuntCaseCreateRequest(
            title=(title_override or rec.title).strip()[:240],
            hypothesis=hyp[:4000],
            priority=priority,  # type: ignore[arg-type]
            tags=[rec.category][:10],
            seed_entity_type=seed_type,  # type: ignore[arg-type]
            seed_entity_id=seed_id,
            seed_label=seed_label,
        ),
    )
    dec = upsert_decision(
        db,
        org_id=org_id,
        actor_user_id=actor_user_id,
        rec=rec,
        decision="converted_to_hunt",
        note=note,
        linked_hunt_case_id=case.id,
    )
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="recommendation.converted_to_hunt",
        target_type="topic_recommendation",
        target_id=str(rec.id),
        details={"hunt_case_id": str(case.id), "case_code": case.case_code},
    )
    db.commit()
    return dec, case.id, case.case_code


def convert_to_report(
    db: Session,
    *,
    org_id: UUID,
    actor_user_id: UUID,
    rec: TopicRecommendation,
    title_override: str | None,
    note: str | None,
) -> tuple[TopicRecommendationDecision, UUID, str]:
    ctx_type = "blank"
    ctx_id: str | None = None
    for trig in rec.trigger_entities or []:
        if not isinstance(trig, dict):
            continue
        et = str(trig.get("entity_type") or "")
        if et in _LINKABLE_REPORT_TYPES and trig.get("entity_id"):
            ctx_type = et
            ctx_id = str(trig["entity_id"])
            break

    report = create_report(
        db,
        org_id=org_id,
        actor_user_id=actor_user_id,
        payload=ReportCreateRequest(
            template_key=rec.recommended_template_key,
            title=(title_override or rec.title).strip()[:240],
            confidence=min(int(rec.confidence), 90),
            epistemic_label="hypothesis",
            source_context_type=ctx_type,  # type: ignore[arg-type]
            source_context_id=ctx_id,
        ),
    )
    dec = upsert_decision(
        db,
        org_id=org_id,
        actor_user_id=actor_user_id,
        rec=rec,
        decision="converted_to_report",
        note=note,
        linked_report_id=report.id,
    )
    record_audit_event(
        db,
        organization_id=org_id,
        actor_user_id=actor_user_id,
        action="recommendation.converted_to_report",
        target_type="topic_recommendation",
        target_id=str(rec.id),
        details={"report_id": str(report.id), "report_number": report.report_number},
    )
    db.commit()
    return dec, report.id, report.report_number
