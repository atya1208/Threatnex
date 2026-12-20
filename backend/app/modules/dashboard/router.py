from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.v1.system import _inspect_migrations
from app.core.config import Settings
from app.core.database import DatabaseManager
from app.core.logging import redact_sensitive
from app.db.models import (
    IOC,
    AIAssistantRun,
    AIProviderConfig,
    AnalystNote,
    AnalystTask,
    AuditLog,
    Campaign,
    CertInAdvisory,
    DetectionRule,
    EnrichmentProviderConfig,
    EntityCorrelation,
    HuntCase,
    IntelligenceBookmark,
    IntelligenceCorrelation,
    IntelligenceItem,
    IntelligenceSource,
    IOCEnrichmentRecord,
    IOCImportBatch,
    IOCRiskAssessment,
    MalwareFamily,
    MitreMapping,
    Notification,
    StixExchangeRun,
    ThreatActor,
    ThreatReport,
    TopicRecommendation,
    TopicRecommendationDecision,
    User,
    UserSession,
    Vulnerability,
)
from app.db.rls import set_tenant_context
from app.modules.auth.dependencies import get_auth_db_session, get_current_session
from app.modules.global_feed.freshness import compute_source_freshness
from app.modules.users.rbac import Permission, has_permission

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/summary")
def get_dashboard_summary(
    request: Request,
    auth: tuple[UserSession, User] = Depends(get_current_session),  # noqa: B008
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, Any]:
    """Return real org-scoped KPIs, recent redacted audit events, and DB/schema status."""
    _sess, actor = auth
    if actor.organization_id is None:
        return {
            "kpis": {
                "total_users": 0,
                "active_users": 0,
                "active_sessions": 0,
                "audit_events_last_7d": 0,
                "open_tasks": 0,
                "high_priority_tasks": 0,
                "total_notes": 0,
                "total_sources": 0,
                "enabled_sources": 0,
                "total_intel_items": 0,
                "failing_sources": 0,
                "total_certin_advisories": 0,
                "critical_high_certin_advisories": 0,
                "global_feed_items": 0,
                "stale_sources": 0,
                "processed_intel_items": 0,
                "pending_processing_items": 0,
                "total_correlations": 0,
                "duplicate_links": 0,
                "total_bookmarks": 0,
                "archived_bookmarks": 0,
                "total_iocs": 0,
                "high_critical_iocs": 0,
                "total_import_batches": 0,
                "warning_iocs": 0,
                "non_routable_iocs": 0,
                "enriched_iocs": 0,
                "enrichment_failures": 0,
                "high_risk_iocs": 0,
                "unknown_risk_iocs": 0,
                "total_threat_actors": 0,
                "active_threat_actors": 0,
                "total_malware_families": 0,
                "active_malware_families": 0,
                "total_campaigns": 0,
                "active_campaigns": 0,
                "total_vulnerabilities": 0,
                "kev_vulnerabilities": 0,
                "total_reports": 0,
                "approved_reports": 0,
                "total_hunt_cases": 0,
                "active_hunt_cases": 0,
                "open_recommendations": 0,
                "converted_recommendations": 0,
                "enabled_providers": 0,
                "degraded_providers": 0,
                "mapped_mitre_techniques": 0,
                "total_entity_correlations": 0,
                "confirmed_entity_correlations": 0,
                "ai_drafts_pending_review": 0,
                "local_ai_status": "unknown",
                "stix_exchange_runs_total": 0,
                "unread_notifications": 0,
                "total_detection_rules": 0,
            },
            "recent_audit_events": [],
            "audit_restricted": True,
            "system": _system_summary(request),
        }

    org_id = actor.organization_id
    set_tenant_context(db, org_id, actor_user_id=actor.id)
    now = datetime.now(UTC)
    seven_days_ago = now - timedelta(days=7)

    total_users = int(
        db.execute(select(func.count(User.id)).where(User.organization_id == org_id)).scalar_one()
        or 0
    )
    active_users = int(
        db.execute(
            select(func.count(User.id))
            .where(User.organization_id == org_id)
            .where(User.is_active.is_(True))
        ).scalar_one()
        or 0
    )
    active_sessions = int(
        db.execute(
            select(func.count(UserSession.id))
            .where(UserSession.organization_id == org_id)
            .where(UserSession.revoked_at.is_(None))
            .where(UserSession.expires_at > now)
        ).scalar_one()
        or 0
    )
    open_tasks = int(
        db.execute(
            select(func.count(AnalystTask.id))
            .where(AnalystTask.organization_id == org_id)
            .where(AnalystTask.status != "done")
        ).scalar_one()
        or 0
    )
    high_priority_tasks = int(
        db.execute(
            select(func.count(AnalystTask.id))
            .where(AnalystTask.organization_id == org_id)
            .where(AnalystTask.status != "done")
            .where(AnalystTask.priority.in_(("high", "critical")))
        ).scalar_one()
        or 0
    )
    total_notes = int(
        db.execute(
            select(func.count(AnalystNote.id)).where(AnalystNote.organization_id == org_id)
        ).scalar_one()
        or 0
    )
    visible_sources = or_(
        IntelligenceSource.organization_id.is_(None),
        IntelligenceSource.organization_id == org_id,
    )
    total_sources = int(
        db.execute(select(func.count(IntelligenceSource.id)).where(visible_sources)).scalar_one()
        or 0
    )
    enabled_sources = int(
        db.execute(
            select(func.count(IntelligenceSource.id))
            .where(visible_sources)
            .where(IntelligenceSource.is_enabled.is_(True))
        ).scalar_one()
        or 0
    )
    visible_items = or_(
        IntelligenceItem.organization_id.is_(None),
        IntelligenceItem.organization_id == org_id,
    )
    total_intel_items = int(
        db.execute(select(func.count(IntelligenceItem.id)).where(visible_items)).scalar_one() or 0
    )
    failing_sources = int(
        db.execute(
            select(func.count(IntelligenceSource.id))
            .where(visible_sources)
            .where(IntelligenceSource.last_status.in_(("error", "rate_limited")))
        ).scalar_one()
        or 0
    )
    visible_certin = or_(
        CertInAdvisory.organization_id.is_(None),
        CertInAdvisory.organization_id == org_id,
    )
    total_certin_advisories = int(
        db.execute(select(func.count(CertInAdvisory.id)).where(visible_certin)).scalar_one() or 0
    )
    critical_high_certin_advisories = int(
        db.execute(
            select(func.count(CertInAdvisory.id))
            .where(visible_certin)
            .where(CertInAdvisory.severity.in_(("critical", "high")))
        ).scalar_one()
        or 0
    )
    global_feed_items = int(
        db.execute(
            select(func.count(IntelligenceItem.id))
            .where(visible_items)
            .where(IntelligenceItem.category != "cert_advisory")
        ).scalar_one()
        or 0
    )
    all_visible_sources = list(
        db.execute(select(IntelligenceSource).where(visible_sources)).scalars().all()
    )
    stale_sources = sum(
        1 for src in all_visible_sources if compute_source_freshness(src, now=now) == "stale"
    )
    processed_intel_items = int(
        db.execute(
            select(func.count(IntelligenceItem.id))
            .where(visible_items)
            .where(IntelligenceItem.processing_status == "processed")
        ).scalar_one()
        or 0
    )
    pending_processing_items = int(
        db.execute(
            select(func.count(IntelligenceItem.id))
            .where(visible_items)
            .where(IntelligenceItem.processing_status == "pending")
        ).scalar_one()
        or 0
    )
    visible_correlations = or_(
        IntelligenceCorrelation.organization_id.is_(None),
        IntelligenceCorrelation.organization_id == org_id,
    )
    total_correlations = int(
        db.execute(
            select(func.count(IntelligenceCorrelation.id)).where(visible_correlations)
        ).scalar_one()
        or 0
    )
    duplicate_links = int(
        db.execute(
            select(func.count(IntelligenceCorrelation.id))
            .where(visible_correlations)
            .where(IntelligenceCorrelation.relation_type.in_(("exact_duplicate", "near_duplicate")))
        ).scalar_one()
        or 0
    )
    total_bookmarks = int(
        db.execute(
            select(func.count(IntelligenceBookmark.id)).where(
                IntelligenceBookmark.organization_id == org_id
            )
        ).scalar_one()
        or 0
    )
    archived_bookmarks = int(
        db.execute(
            select(func.count(IntelligenceBookmark.id))
            .where(IntelligenceBookmark.organization_id == org_id)
            .where(IntelligenceBookmark.is_archived.is_(True))
        ).scalar_one()
        or 0
    )
    total_iocs = int(
        db.execute(select(func.count(IOC.id)).where(IOC.organization_id == org_id)).scalar_one()
        or 0
    )
    high_critical_iocs = int(
        db.execute(
            select(func.count(IOC.id))
            .where(IOC.organization_id == org_id)
            .where(IOC.severity.in_(("high", "critical")))
        ).scalar_one()
        or 0
    )
    total_import_batches = int(
        db.execute(
            select(func.count(IOCImportBatch.id)).where(IOCImportBatch.organization_id == org_id)
        ).scalar_one()
        or 0
    )
    warning_iocs = int(
        db.execute(
            select(func.count(IOC.id))
            .where(IOC.organization_id == org_id)
            .where(IOC.validation_status == "warning")
        ).scalar_one()
        or 0
    )
    non_routable_iocs = int(
        db.execute(
            select(func.count(IOC.id))
            .where(IOC.organization_id == org_id)
            .where(IOC.is_routable.is_(False))
        ).scalar_one()
        or 0
    )
    enriched_iocs = int(
        db.execute(
            select(func.count(func.distinct(IOCEnrichmentRecord.ioc_id)))
            .where(IOCEnrichmentRecord.organization_id == org_id)
            .where(IOCEnrichmentRecord.status == "ok")
        ).scalar_one()
        or 0
    )
    enrichment_failures = int(
        db.execute(
            select(func.count(IOCEnrichmentRecord.id))
            .where(IOCEnrichmentRecord.organization_id == org_id)
            .where(
                IOCEnrichmentRecord.status.in_(("timeout", "rate_limited", "error", "ssrf_blocked"))
            )
        ).scalar_one()
        or 0
    )
    risk_rows = list(
        db.execute(
            select(IOCRiskAssessment)
            .where(IOCRiskAssessment.organization_id == org_id)
            .order_by(IOCRiskAssessment.assessed_at.desc(), IOCRiskAssessment.id.desc())
        )
        .scalars()
        .all()
    )
    latest_risk_by_ioc: dict[object, IOCRiskAssessment] = {}
    for r_row in risk_rows:
        if r_row.ioc_id not in latest_risk_by_ioc:
            latest_risk_by_ioc[r_row.ioc_id] = r_row
    high_risk_iocs = sum(
        1 for r in latest_risk_by_ioc.values() if r.risk_band in ("critical", "high")
    )
    unknown_risk_iocs = sum(
        1
        for r in latest_risk_by_ioc.values()
        if r.risk_band == "unknown" or r.data_completeness == "insufficient"
    )
    visible_actors = or_(
        ThreatActor.organization_id.is_(None),
        ThreatActor.organization_id == org_id,
    )
    total_threat_actors = int(
        db.execute(select(func.count(ThreatActor.id)).where(visible_actors)).scalar_one() or 0
    )
    active_threat_actors = int(
        db.execute(
            select(func.count(ThreatActor.id))
            .where(visible_actors)
            .where(ThreatActor.activity_status == "active")
        ).scalar_one()
        or 0
    )
    visible_malware = or_(
        MalwareFamily.organization_id.is_(None),
        MalwareFamily.organization_id == org_id,
    )
    total_malware_families = int(
        db.execute(select(func.count(MalwareFamily.id)).where(visible_malware)).scalar_one() or 0
    )
    active_malware_families = int(
        db.execute(
            select(func.count(MalwareFamily.id))
            .where(visible_malware)
            .where(MalwareFamily.activity_status == "active")
        ).scalar_one()
        or 0
    )
    visible_campaigns = or_(
        Campaign.organization_id.is_(None),
        Campaign.organization_id == org_id,
    )
    total_campaigns = int(
        db.execute(select(func.count(Campaign.id)).where(visible_campaigns)).scalar_one() or 0
    )
    active_campaigns = int(
        db.execute(
            select(func.count(Campaign.id))
            .where(visible_campaigns)
            .where(Campaign.status == "active")
        ).scalar_one()
        or 0
    )
    visible_vulns = or_(
        Vulnerability.organization_id.is_(None),
        Vulnerability.organization_id == org_id,
    )
    total_vulnerabilities = int(
        db.execute(select(func.count(Vulnerability.id)).where(visible_vulns)).scalar_one() or 0
    )
    kev_vulnerabilities = int(
        db.execute(
            select(func.count(Vulnerability.id))
            .where(visible_vulns)
            .where(Vulnerability.is_kev.is_(True))
        ).scalar_one()
        or 0
    )
    total_reports = int(
        db.execute(
            select(func.count(ThreatReport.id)).where(ThreatReport.organization_id == org_id)
        ).scalar_one()
        or 0
    )
    approved_reports = int(
        db.execute(
            select(func.count(ThreatReport.id))
            .where(ThreatReport.organization_id == org_id)
            .where(ThreatReport.workflow_status == "approved")
        ).scalar_one()
        or 0
    )
    total_hunt_cases = int(
        db.execute(
            select(func.count(HuntCase.id)).where(HuntCase.organization_id == org_id)
        ).scalar_one()
        or 0
    )
    active_hunt_cases = int(
        db.execute(
            select(func.count(HuntCase.id))
            .where(HuntCase.organization_id == org_id)
            .where(HuntCase.status.in_(("open", "active", "monitoring")))
        ).scalar_one()
        or 0
    )
    total_recs = int(
        db.execute(
            select(func.count(TopicRecommendation.id)).where(
                TopicRecommendation.organization_id == org_id
            )
        ).scalar_one()
        or 0
    )
    closed_recs = int(
        db.execute(
            select(func.count(TopicRecommendationDecision.id))
            .where(TopicRecommendationDecision.organization_id == org_id)
            .where(
                TopicRecommendationDecision.decision.in_(
                    ("dismissed", "converted_to_hunt", "converted_to_report")
                )
            )
        ).scalar_one()
        or 0
    )
    converted_recommendations = int(
        db.execute(
            select(func.count(TopicRecommendationDecision.id))
            .where(TopicRecommendationDecision.organization_id == org_id)
            .where(
                TopicRecommendationDecision.decision.in_(
                    ("converted_to_hunt", "converted_to_report")
                )
            )
        ).scalar_one()
        or 0
    )
    open_recommendations = max(0, total_recs - closed_recs)
    enabled_providers = int(
        db.execute(
            select(func.count(EnrichmentProviderConfig.id))
            .where(EnrichmentProviderConfig.organization_id == org_id)
            .where(EnrichmentProviderConfig.is_enabled.is_(True))
        ).scalar_one()
        or 0
    )
    degraded_providers = int(
        db.execute(
            select(func.count(EnrichmentProviderConfig.id))
            .where(EnrichmentProviderConfig.organization_id == org_id)
            .where(EnrichmentProviderConfig.is_enabled.is_(True))
            .where(
                EnrichmentProviderConfig.last_health_status.in_(
                    ("degraded", "rate_limited", "unavailable")
                )
            )
        ).scalar_one()
        or 0
    )
    mapped_mitre_techniques = int(
        db.execute(
            select(func.count(func.distinct(MitreMapping.technique_id))).where(
                or_(
                    MitreMapping.organization_id.is_(None),
                    MitreMapping.organization_id == org_id,
                )
            )
        ).scalar_one()
        or 0
    )
    visible_entity_corrs = or_(
        EntityCorrelation.organization_id.is_(None),
        EntityCorrelation.organization_id == org_id,
    )
    total_entity_correlations = int(
        db.execute(
            select(func.count(EntityCorrelation.id)).where(visible_entity_corrs)
        ).scalar_one()
        or 0
    )
    confirmed_entity_correlations = int(
        db.execute(
            select(func.count(EntityCorrelation.id))
            .where(visible_entity_corrs)
            .where(EntityCorrelation.review_status == "confirmed")
        ).scalar_one()
        or 0
    )
    ai_drafts_pending_review = int(
        db.execute(
            select(func.count(AIAssistantRun.id))
            .where(AIAssistantRun.organization_id == org_id)
            .where(AIAssistantRun.review_status == "draft_unreviewed")
            .where(AIAssistantRun.status.in_(("completed", "fallback_offline")))
        ).scalar_one()
        or 0
    )
    local_ai_status_val = db.execute(
        select(AIProviderConfig.last_health_status)
        .where(AIProviderConfig.organization_id == org_id)
        .where(AIProviderConfig.provider_key == "ollama_local")
    ).scalar_one_or_none()
    local_ai_status = str(local_ai_status_val) if local_ai_status_val else "disabled"
    stix_exchange_runs_total = int(
        db.execute(
            select(func.count(StixExchangeRun.id)).where(StixExchangeRun.organization_id == org_id)
        ).scalar_one()
        or 0
    )
    unread_notifications = int(
        db.execute(
            select(func.count(Notification.id))
            .where(Notification.organization_id == org_id)
            .where(Notification.delivery_status == "in_app_unread")
        ).scalar_one()
        or 0
    )
    total_detection_rules = int(
        db.execute(
            select(func.count(DetectionRule.id)).where(DetectionRule.organization_id == org_id)
        ).scalar_one()
        or 0
    )

    can_read_audit = has_permission(actor.role, Permission.AUDIT_READ)
    audit_events_7d = 0
    recent_events: list[dict[str, Any]] = []
    if can_read_audit:
        audit_events_7d = int(
            db.execute(
                select(func.count(AuditLog.id))
                .where(AuditLog.organization_id == org_id)
                .where(AuditLog.created_at >= seven_days_ago)
            ).scalar_one()
            or 0
        )
        rows = list(
            db.execute(
                select(AuditLog)
                .where(AuditLog.organization_id == org_id)
                .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
                .limit(5)
            )
            .scalars()
            .all()
        )
        for row in rows:
            safe_details = redact_sensitive(row.details or {})
            recent_events.append(
                {
                    "id": str(row.id),
                    "action": row.action,
                    "actor_user_id": str(row.actor_user_id) if row.actor_user_id else None,
                    "target_type": row.target_type,
                    "target_id": row.target_id,
                    "details": safe_details if isinstance(safe_details, dict) else {},
                    "created_at": row.created_at.isoformat(),
                }
            )

    return {
        "kpis": {
            "total_users": total_users,
            "active_users": active_users,
            "active_sessions": active_sessions,
            "audit_events_last_7d": audit_events_7d,
            "open_tasks": open_tasks,
            "high_priority_tasks": high_priority_tasks,
            "total_notes": total_notes,
            "total_sources": total_sources,
            "enabled_sources": enabled_sources,
            "total_intel_items": total_intel_items,
            "failing_sources": failing_sources,
            "total_certin_advisories": total_certin_advisories,
            "critical_high_certin_advisories": critical_high_certin_advisories,
            "global_feed_items": global_feed_items,
            "stale_sources": stale_sources,
            "processed_intel_items": processed_intel_items,
            "pending_processing_items": pending_processing_items,
            "total_correlations": total_correlations,
            "duplicate_links": duplicate_links,
            "total_bookmarks": total_bookmarks,
            "archived_bookmarks": archived_bookmarks,
            "total_iocs": total_iocs,
            "high_critical_iocs": high_critical_iocs,
            "total_import_batches": total_import_batches,
            "warning_iocs": warning_iocs,
            "non_routable_iocs": non_routable_iocs,
            "enriched_iocs": enriched_iocs,
            "enrichment_failures": enrichment_failures,
            "high_risk_iocs": high_risk_iocs,
            "unknown_risk_iocs": unknown_risk_iocs,
            "total_threat_actors": total_threat_actors,
            "active_threat_actors": active_threat_actors,
            "total_malware_families": total_malware_families,
            "active_malware_families": active_malware_families,
            "total_campaigns": total_campaigns,
            "active_campaigns": active_campaigns,
            "total_vulnerabilities": total_vulnerabilities,
            "kev_vulnerabilities": kev_vulnerabilities,
            "total_reports": total_reports,
            "approved_reports": approved_reports,
            "total_hunt_cases": total_hunt_cases,
            "active_hunt_cases": active_hunt_cases,
            "open_recommendations": open_recommendations,
            "converted_recommendations": converted_recommendations,
            "enabled_providers": enabled_providers,
            "degraded_providers": degraded_providers,
            "mapped_mitre_techniques": mapped_mitre_techniques,
            "total_entity_correlations": total_entity_correlations,
            "confirmed_entity_correlations": confirmed_entity_correlations,
            "ai_drafts_pending_review": ai_drafts_pending_review,
            "local_ai_status": local_ai_status,
            "stix_exchange_runs_total": stix_exchange_runs_total,
            "unread_notifications": unread_notifications,
            "total_detection_rules": total_detection_rules,
        },
        "recent_audit_events": recent_events,
        "audit_restricted": not can_read_audit,
        "system": _system_summary(request),
        "generated_at_utc": now.isoformat().replace("+00:00", "Z"),
    }


def _system_summary(request: Request) -> dict[str, Any]:
    settings: Settings = request.app.state.settings
    db_manager: DatabaseManager = request.app.state.db_manager
    health = db_manager.check_connection()
    migrations = _inspect_migrations()
    return {
        "version": settings.app_version,
        "database_status": health.status,
        "database_latency_ms": health.latency_ms,
        "schema_head": migrations.get("head_revision"),
        "total_migrations": migrations.get("total_revisions", 0),
    }
